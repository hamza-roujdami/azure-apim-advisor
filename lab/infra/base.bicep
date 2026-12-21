// Lab base: shared services + three classic APIM instances (Developer tier).
// LAB ONLY. This writes to the lab subscription. The assessment tool itself never writes.

@description('Region for all lab resources.')
param location string = resourceGroup().location

@description('Short prefix for resource names.')
param prefix string = 'apimassess'

@description('Publisher email required by API Management. Use a fictional address.')
param publisherEmail string = 'noreply@contoso.com'

@description('Base64 DER of a public CA certificate (no private key) for the dev CA-store scenario. Empty to skip.')
param caCertificateBase64 string = ''

@description('Fake value stored as a Key Vault secret. Not a real credential.')
@secure()
param fakeSecretValue string = newGuid()

var suffix = substring(uniqueString(resourceGroup().id), 0, 5)
var envs = [
  { name: 'dev', legacyTls: true }
  { name: 'uat', legacyTls: false }
  { name: 'prod', legacyTls: false }
]

resource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'law-${prefix}-${suffix}'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

resource appi 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-${prefix}-${suffix}'
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: law.id
  }
}

resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'kv-${prefix}-${suffix}'
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
  }
}

resource kvSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'partner-llm-key'
  properties: { value: fakeSecretValue }
}

resource ai 'Microsoft.CognitiveServices/accounts@2024-10-01' = {
  name: 'ais-${prefix}-${suffix}'
  location: location
  kind: 'AIServices'
  sku: { name: 'S0' }
  identity: { type: 'SystemAssigned' }
  properties: {
    customSubDomainName: 'ais-${prefix}-${suffix}'
    publicNetworkAccess: 'Enabled'
    // Key auth stays on so the "messy" dev instance can use an API key.
    disableLocalAuth: false
  }
}

resource chat 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = {
  parent: ai
  name: 'gpt-4.1-mini'
  sku: { name: 'GlobalStandard', capacity: 20 }
  properties: {
    model: { format: 'OpenAI', name: 'gpt-4.1-mini', version: '2025-04-14' }
  }
}

resource embed 'Microsoft.CognitiveServices/accounts/deployments@2024-10-01' = {
  parent: ai
  name: 'text-embedding-3-small'
  sku: { name: 'GlobalStandard', capacity: 20 }
  properties: {
    model: { format: 'OpenAI', name: 'text-embedding-3-small', version: '1' }
  }
  dependsOn: [ chat ]
}

resource apim 'Microsoft.ApiManagement/service@2024-05-01' = [for e in envs: {
  name: 'apim-${prefix}-${e.name}-${suffix}'
  location: location
  sku: { name: 'Developer', capacity: 1 }
  identity: { type: 'SystemAssigned' }
  tags: { environment: e.name, purpose: 'apim-assessment-lab' }
  properties: {
    publisherEmail: publisherEmail
    publisherName: 'Contoso Lab'
    customProperties: {
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10': string(e.legacyTls)
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls11': string(e.legacyTls)
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls10': string(e.legacyTls)
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls11': string(e.legacyTls)
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TripleDes168': string(e.legacyTls)
    }
    certificates: (e.name == 'dev' && !empty(caCertificateBase64)) ? [
      {
        encodedCertificate: caCertificateBase64
        storeName: 'Root'
      }
    ] : []
  }
}]

// Diagnostics: uat and prod send resource-specific logs to Log Analytics. dev has none (messy).
resource diag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = [for (e, i) in envs: if (e.name != 'dev') {
  name: 'to-law'
  scope: apim[i]
  properties: {
    workspaceId: law.id
    logAnalyticsDestinationType: 'Dedicated'
    logs: [
      { categoryGroup: 'allLogs', enabled: true }
    ]
    metrics: [
      { category: 'AllMetrics', enabled: true }
    ]
  }
}]

// Roles for gateway identities.
var roleOpenAIUser = '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd' // Cognitive Services OpenAI User
var roleCogUser = 'a97b65f3-24c7-4388-baec-2e87135dc908' // Cognitive Services User (content safety)
var roleKvSecretsUser = '4633458b-17de-408a-b874-0445c86b69e6' // Key Vault Secrets User (public built-in role ID) gitleaks:allow

resource raOpenAI 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (e, i) in envs: if (e.name != 'dev') {
  name: guid(ai.id, apim[i].id, roleOpenAIUser)
  scope: ai
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleOpenAIUser)
    principalId: apim[i].identity.principalId
    principalType: 'ServicePrincipal'
  }
}]

resource raCog 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (e, i) in envs: if (e.name == 'prod') {
  name: guid(ai.id, apim[i].id, roleCogUser)
  scope: ai
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleCogUser)
    principalId: apim[i].identity.principalId
    principalType: 'ServicePrincipal'
  }
}]

resource raKv 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (e, i) in envs: if (e.name != 'dev') {
  name: guid(kv.id, apim[i].id, roleKvSecretsUser)
  scope: kv
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleKvSecretsUser)
    principalId: apim[i].identity.principalId
    principalType: 'ServicePrincipal'
  }
}]

output apimNames array = [for (e, i) in envs: apim[i].name]
output aiName string = ai.name
output aiEndpoint string = ai.properties.endpoint
output kvName string = kv.name
output kvUri string = kv.properties.vaultUri
output lawId string = law.id
output appiId string = appi.id
