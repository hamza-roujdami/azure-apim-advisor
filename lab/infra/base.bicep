// Lab base: shared services, a Foundry account with a project and models, a VNet,
// three classic API Management instances (dev, uat, prod),
// and a Container Apps environment for self-hosted agents.
// LAB ONLY. This writes to the lab subscription. The assessment tool itself never writes.

@description('Region for all lab resources.')
param location string = resourceGroup().location

@description('Short prefix for resource names.')
param prefix string = 'apimassess'

@description('Publisher email required by API Management. Use a fictional address.')
param publisherEmail string = 'noreply@contoso.com'

@description('Base64 DER of a public CA certificate (no private key) for the "CA certificate in global list" scenario. Empty to skip.')
param caCertificateBase64 string = ''

@description('Fake value stored as a Key Vault secret. Not a real credential.')
@secure()
param fakeSecretValue string = newGuid()

var suffix = substring(uniqueString(resourceGroup().id), 0, 5)
// Classic instances to deploy, with their environment. Legacy TLS is on deliberately (a hardening finding and a v2 workaround).
// Developer, Basic and Standard have no VNet injection here; use sku 'Premium' with vnet true to test it (60-90 min to provision).
@description('Classic instances: name (environment), sku, legacyTls, vnet. Use each SKU once: the SKU is part of the name.')
param envs array = [
  { name: 'dev', sku: 'Developer', legacyTls: true, vnet: false }
  { name: 'uat', sku: 'Basic', legacyTls: false, vnet: false }
  { name: 'prod', sku: 'Standard', legacyTls: true, vnet: false }
]

resource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'law-${prefix}-${suffix}'
  location: location
  properties: { sku: { name: 'PerGB2018' }, retentionInDays: 30 }
}

resource appi 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-${prefix}-${suffix}'
  location: location
  kind: 'web'
  properties: { Application_Type: 'web', WorkspaceResourceId: law.id }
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

// ---------- Foundry: account, project, models ----------
resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' = {
  name: 'fdy-${prefix}-${suffix}'
  location: location
  kind: 'AIServices'
  sku: { name: 'S0' }
  identity: { type: 'SystemAssigned' }
  properties: {
    customSubDomainName: 'fdy-${prefix}-${suffix}'
    allowProjectManagement: true
    publicNetworkAccess: 'Enabled'
    disableLocalAuth: true
  }
}

resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' = {
  parent: foundry
  name: 'proj-agents'
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    displayName: 'Agents project'
    description: 'Lab project hosting prompt and hosted agents that consume API Management.'
  }
  dependsOn: [ nano ]
}

resource chat 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: foundry
  name: 'gpt-4.1-mini'
  sku: { name: 'GlobalStandard', capacity: 30 }
  properties: { model: { format: 'OpenAI', name: 'gpt-4.1-mini', version: '2025-04-14' } }
}

resource nano 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: foundry
  name: 'gpt-4.1-nano'
  sku: { name: 'GlobalStandard', capacity: 30 }
  properties: { model: { format: 'OpenAI', name: 'gpt-4.1-nano', version: '2025-04-14' } }
  dependsOn: [ chat ]
}

// ---------- Network for the Premium instance (external VNet mode) ----------
resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-apim-${suffix}'
  location: location
  properties: {
    securityRules: [
      { name: 'in-mgmt', properties: { priority: 100, direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: 'ApiManagement', sourcePortRange: '*', destinationAddressPrefix: 'VirtualNetwork', destinationPortRange: '3443' } }
      { name: 'in-lb', properties: { priority: 110, direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: 'AzureLoadBalancer', sourcePortRange: '*', destinationAddressPrefix: 'VirtualNetwork', destinationPortRange: '6390' } }
      { name: 'in-https', properties: { priority: 120, direction: 'Inbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: 'Internet', sourcePortRange: '*', destinationAddressPrefix: 'VirtualNetwork', destinationPortRange: '443' } }
      { name: 'out-storage', properties: { priority: 100, direction: 'Outbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: 'VirtualNetwork', sourcePortRange: '*', destinationAddressPrefix: 'Storage', destinationPortRange: '443' } }
      { name: 'out-sql', properties: { priority: 110, direction: 'Outbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: 'VirtualNetwork', sourcePortRange: '*', destinationAddressPrefix: 'Sql', destinationPortRange: '1433' } }
      { name: 'out-kv', properties: { priority: 120, direction: 'Outbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: 'VirtualNetwork', sourcePortRange: '*', destinationAddressPrefix: 'AzureKeyVault', destinationPortRange: '443' } }
      { name: 'out-monitor', properties: { priority: 130, direction: 'Outbound', access: 'Allow', protocol: 'Tcp', sourceAddressPrefix: 'VirtualNetwork', sourcePortRange: '*', destinationAddressPrefix: 'AzureMonitor', destinationPortRanges: [ '1886', '443' ] } }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-${prefix}-${suffix}'
  location: location
  properties: {
    addressSpace: { addressPrefixes: [ '10.40.0.0/16' ] }
    subnets: [
      { name: 'snet-apim', properties: { addressPrefix: '10.40.1.0/27', networkSecurityGroup: { id: nsg.id } } }
    ]
  }
}

// ---------- API Management (classic tiers) ----------
resource apim 'Microsoft.ApiManagement/service@2024-05-01' = [for e in envs: {
  name: 'apim-${prefix}-${toLower(e.sku)}-${suffix}'
  location: location
  sku: { name: e.sku, capacity: 1 }
  identity: { type: 'SystemAssigned' }
  tags: { environment: e.name, purpose: 'apim-assessment-lab' }
  properties: {
    publisherEmail: publisherEmail
    publisherName: 'Contoso Lab'
    virtualNetworkType: e.vnet ? 'External' : 'None'
    virtualNetworkConfiguration: e.vnet ? { subnetResourceId: vnet.properties.subnets[0].id } : null
    customProperties: {
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10': string(e.legacyTls)
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls11': string(e.legacyTls)
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls10': string(e.legacyTls)
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls11': string(e.legacyTls)
      'Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TripleDes168': string(e.legacyTls)
    }
    certificates: !empty(caCertificateBase64) ? [ { encodedCertificate: caCertificateBase64, storeName: 'Root' } ] : []
  }
}]

// Diagnostics: resource-specific logs to Log Analytics.
resource diag 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = [for (e, i) in envs: {
  name: 'to-law'
  scope: apim[i]
  properties: {
    workspaceId: law.id
    logAnalyticsDestinationType: 'Dedicated'
    logs: [ { categoryGroup: 'allLogs', enabled: true } ]
    metrics: [ { category: 'AllMetrics', enabled: true } ]
  }
}]

// ---------- Roles for gateway identities ----------
var roleOpenAIUser = '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd' // Cognitive Services OpenAI User
var roleCogUser = 'a97b65f3-24c7-4388-baec-2e87135dc908' // Cognitive Services User (content safety)
var roleKvSecretsUser = '4633458b-17de-408a-b874-0445c86b69e6' // Key Vault Secrets User (public built-in role ID) gitleaks:allow

resource raOpenAI 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (e, i) in envs: {
  name: guid(foundry.id, apim[i].id, roleOpenAIUser)
  scope: foundry
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleOpenAIUser)
    principalId: apim[i].identity.principalId
    principalType: 'ServicePrincipal'
  }
}]

resource raCog 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (e, i) in envs: {
  name: guid(foundry.id, apim[i].id, roleCogUser)
  scope: foundry
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleCogUser)
    principalId: apim[i].identity.principalId
    principalType: 'ServicePrincipal'
  }
}]

resource raKv 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (e, i) in envs: {
  name: guid(kv.id, apim[i].id, roleKvSecretsUser)
  scope: kv
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleKvSecretsUser)
    principalId: apim[i].identity.principalId
    principalType: 'ServicePrincipal'
  }
}]

// Project identity can call models in its own account (direct prompt agent).
resource raProject 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(foundry.id, project.id, roleOpenAIUser)
  scope: foundry
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleOpenAIUser)
    principalId: project.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// ---------- Container Apps environment for self-hosted agents ----------
resource acaEnv 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: 'cae-${prefix}-${suffix}'
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: { customerId: law.properties.customerId, sharedKey: law.listKeys().primarySharedKey }
    }
  }
}

output apims array = [for (e, i) in envs: { env: e.name, name: apim[i].name, sku: e.sku }]
output foundryName string = foundry.name
output projectName string = project.name
output kvName string = kv.name
output appiName string = appi.name
output acaEnvName string = acaEnv.name
output lawId string = law.id
