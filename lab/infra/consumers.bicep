// Lab consumers: Foundry project connections to API Management, and self-hosted agents on Container Apps.
// LAB ONLY. Reads lab subscription keys to wire connections; the assessment tool never does.

param location string = resourceGroup().location
param foundryName string
param projectName string
param acaEnvName string
param apimName string

resource foundry 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = { name: foundryName }
resource project 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' existing = { parent: foundry, name: projectName }
resource prod 'Microsoft.ApiManagement/service@2024-05-01' existing = { name: apimName }
resource legacyKey 'Microsoft.ApiManagement/service/subscriptions@2024-05-01' existing = { parent: prod, name: 'legacy-app' }
resource acaEnv 'Microsoft.App/managedEnvironments@2024-03-01' existing = { name: acaEnvName }

var models = string([
  { name: 'gpt-4.1-mini', properties: { model: { name: 'gpt-4.1-mini', version: '2025-04-14', format: 'OpenAI' } } }
])

// Recommended pattern: project managed identity, Entra token validated by the gateway.
resource connProd 'Microsoft.CognitiveServices/accounts/projects/connections@2025-04-01-preview' = {
  parent: project
  name: 'apim-prod-models'
  properties: {
    category: 'ApiManagement'
    target: '${prod.properties.gatewayUrl}/openai'
    #disable-next-line BCP036
    authType: 'ProjectManagedIdentity' // as in the official Foundry APIM connection sample
    #disable-next-line BCP037
    audience: 'https://cognitiveservices.azure.com'
    isSharedToAll: true
    metadata: { deploymentInPath: 'true', inferenceAPIVersion: '2024-10-21', models: models }
  }
}

// Legacy pattern: shared subscription key stored in the connection.
resource connLegacy 'Microsoft.CognitiveServices/accounts/projects/connections@2025-04-01-preview' = {
  parent: project
  name: 'apim-legacy-models'
  properties: {
    category: 'ApiManagement'
    target: '${prod.properties.gatewayUrl}/openai-legacy'
    authType: 'ApiKey'
    isSharedToAll: true
    credentials: { key: legacyKey.listSecrets().primaryKey }
    metadata: { deploymentInPath: 'true', inferenceAPIVersion: '2024-10-21', models: models }
  }
}

var chatPath = '/deployments/gpt-4.1-mini/chat/completions?api-version=2024-10-21'
var code = loadFileAsBase64('../agents/aca_agent.py')
var runner = 'import base64,os;exec(base64.b64decode(os.environ["AGENT_CODE"]))'

// Self-hosted agent, good pattern: managed identity, Entra token to the hardened model API.
resource ordersAssistant 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-orders-assistant'
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    managedEnvironmentId: acaEnv.id
    template: {
      containers: [
        {
          name: 'agent'
          image: 'mcr.microsoft.com/azurelinux/base/python:3.12'
          command: [ 'python3', '-c', runner ]
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          env: [
            { name: 'AGENT_CODE', value: code }
            { name: 'APIM_ENDPOINT', value: '${prod.properties.gatewayUrl}/openai${chatPath}' }
            { name: 'INTERVAL_SECONDS', value: '120' }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
}

// Self-hosted agent, legacy pattern: shared key in a plain environment variable.
resource legacyBot 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-legacy-bot'
  location: location
  properties: {
    managedEnvironmentId: acaEnv.id
    template: {
      containers: [
        {
          name: 'agent'
          image: 'mcr.microsoft.com/azurelinux/base/python:3.12'
          command: [ 'python3', '-c', runner ]
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          env: [
            { name: 'AGENT_CODE', value: code }
            { name: 'APIM_ENDPOINT', value: '${prod.properties.gatewayUrl}/openai-legacy${chatPath}' }
            { name: 'APIM_EXTRA_URLS', value: '${prod.properties.gatewayUrl}/orders/orders,${prod.properties.gatewayUrl}/invoices/invoices' }
            { name: 'APIM_KEY', value: legacyKey.listSecrets().primaryKey }
            { name: 'INTERVAL_SECONDS', value: '90' }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
}

output projectEndpoint string = project.properties.endpoints['AI Foundry API']
