// Lab scenarios on one classic instance: hardened, partial and legacy patterns side by side.
// LAB ONLY. All names are fictional. Fake keys are not real credentials.

param apimName string
param foundryName string
param kvName string
param appiName string

@description('Self-hosted gateway scenario (classic Developer and Premium only).')
param selfHostedGateway bool = false

var fakeLiteralKey = 'sk-contosolabfake0000000000000000000000'
var fakePartnerKey = 'Q29udG9zb0xhYkZha2VQYXJ0bmVyS2V5MDAwMDAwMDAwMDAwMDAwMA==' // fake value to trigger detection, not a credential gitleaks:allow
var cogScope = 'https://cognitiveservices.azure.com'

resource apim 'Microsoft.ApiManagement/service@2024-05-01' existing = { name: apimName }
resource ai 'Microsoft.CognitiveServices/accounts@2025-06-01' existing = { name: foundryName }
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' existing = { name: kvName }
resource appi 'Microsoft.Insights/components@2020-02-02' existing = { name: appiName }

// ---------- Named values ----------
resource nvTenant 'Microsoft.ApiManagement/service/namedValues@2025-09-01-preview' = {
  parent: apim
  name: 'tenant-id'
  properties: { displayName: 'tenant-id', secret: false, value: tenant().tenantId }
}

resource nvPartnerPlain 'Microsoft.ApiManagement/service/namedValues@2025-09-01-preview' = {
  parent: apim
  name: 'partner-llm-key'
  properties: { displayName: 'partner-llm-key', secret: false, value: fakePartnerKey }
}

resource nvPartnerKv 'Microsoft.ApiManagement/service/namedValues@2025-09-01-preview' = {
  parent: apim
  name: 'partner-llm-key-kv'
  properties: { displayName: 'partner-llm-key-kv', secret: true, keyVault: { secretIdentifier: '${kv.properties.vaultUri}secrets/partner-llm-key' } }
}

resource nvFoundryKey 'Microsoft.ApiManagement/service/namedValues@2025-09-01-preview' = {
  parent: apim
  name: 'foundry-key'
  properties: { displayName: 'foundry-key', secret: true, value: 'fake-foundry-key-not-real-0000000000' } // leftover key, as often found
}

// ---------- Backends ----------
var breaker = {
  rules: [
    {
      name: 'model-errors'
      failureCondition: { count: 3, interval: 'PT1M', statusCodeRanges: [ { min: 429, max: 429 }, { min: 500, max: 599 } ] }
      tripDuration: 'PT1M'
      acceptRetryAfter: true
    }
  ]
}

resource beFoundry 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = {
  parent: apim
  name: 'foundry-openai-endpoint'
  properties: { url: '${ai.properties.endpoint}openai', protocol: 'http', circuitBreaker: breaker }
}

resource beFoundry2 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = {
  parent: apim
  name: 'foundry-openai-endpoint-2'
  properties: { url: '${ai.properties.endpoint}openai', protocol: 'http', circuitBreaker: breaker }
}

resource bePool 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = {
  parent: apim
  name: 'foundry-pool'
  properties: {
    type: 'Pool'
    pool: { services: [ { id: beFoundry.id, priority: 1 }, { id: beFoundry2.id, priority: 2 } ] }
  }
}

resource beSafety 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = {
  parent: apim
  name: 'content-safety-backend'
  properties: {
    url: ai.properties.endpoint
    protocol: 'http'
    credentials: {
      #disable-next-line BCP037
      managedIdentity: { resource: cogScope }
    }
  }
}

resource bePartner 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = {
  parent: apim
  name: 'partner-llm'
  properties: {
    url: 'https://compass-llm.contoso.invalid/v1'
    protocol: 'http'
    credentials: { header: { 'api-key': [ fakeLiteralKey ] } }
  }
}

resource beLearn 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = {
  parent: apim
  name: 'learn-mcp-backend'
  properties: { url: 'https://learn.microsoft.com/api', protocol: 'http' }
}

// ---------- Model APIs (Azure OpenAI dialect over Foundry) ----------
var tail = '''
  <backend><base /></backend>
  <outbound><base /></outbound>
  <on-error><base /></on-error>
</policies>'''

// Hardened: Entra, pool, managed identity, token limit per calling app, metrics, content safety.
var hardened = '''<policies>
  <inbound>
    <base />
    <validate-azure-ad-token tenant-id="{{tenant-id}}" output-token-variable-name="jwt">
      <audiences><audience>https://cognitiveservices.azure.com</audience></audiences>
    </validate-azure-ad-token>
    <set-backend-service backend-id="foundry-pool" />
    <authentication-managed-identity resource="https://cognitiveservices.azure.com" />
    <llm-token-limit counter-key="@(((Jwt)context.Variables[&quot;jwt&quot;]).Claims.GetValueOrDefault(&quot;appid&quot;, &quot;unknown&quot;))" tokens-per-minute="5000" estimate-prompt-tokens="false" remaining-tokens-header-name="x-remaining-tokens" />
    <llm-emit-token-metric namespace="llm-metrics">
      <dimension name="API ID" />
      <dimension name="Client app" value="@(((Jwt)context.Variables[&quot;jwt&quot;]).Claims.GetValueOrDefault(&quot;appid&quot;, &quot;unknown&quot;))" />
    </llm-emit-token-metric>
    <llm-content-safety backend-id="content-safety-backend" shield-prompt="true">
      <categories output-type="EightSeverityLevels">
        <category name="Hate" threshold="4" />
        <category name="Violence" threshold="4" />
      </categories>
    </llm-content-safety>
  </inbound>
  <backend>
    <retry condition="@(context.Response.StatusCode == 429 || context.Response.StatusCode >= 500)" count="2" interval="1" first-fast-retry="true">
      <forward-request buffer-request-body="true" />
    </retry>
  </backend>
  <outbound><base /></outbound>
  <on-error><base /></on-error>
</policies>'''

// Partial: subscription key callers, managed identity to the backend, limit keyed on the subscription.
#disable-next-line prefer-interpolation // multi-line strings cannot be interpolated
var partial = concat('''<policies>
  <inbound>
    <base />
    <set-backend-service backend-id="foundry-openai-endpoint" />
    <authentication-managed-identity resource="https://cognitiveservices.azure.com" />
    <llm-token-limit counter-key="@(context.Subscription.Id)" tokens-per-minute="2000" estimate-prompt-tokens="false" />
    <llm-emit-token-metric namespace="llm-metrics">
      <dimension name="API ID" />
      <dimension name="Subscription ID" />
    </llm-emit-token-metric>
  </inbound>''', tail)

// Legacy: subscription key only, no limits, no metrics, single backend.
#disable-next-line prefer-interpolation // multi-line strings cannot be interpolated
var legacy = concat('''<policies>
  <inbound>
    <base />
    <set-backend-service backend-id="foundry-openai-endpoint" />
    <authentication-managed-identity resource="https://cognitiveservices.azure.com" />
  </inbound>''', tail)

var modelApis = [
  { name: 'azure-openai', path: 'openai', policy: hardened, key: false }
  { name: 'azure-openai-team', path: 'openai-team', policy: partial, key: true }
  { name: 'azure-openai-legacy', path: 'openai-legacy', policy: legacy, key: true }
]

resource modelApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = [for m in modelApis: {
  parent: apim
  name: m.name
  properties: {
    displayName: m.name
    path: m.path
    protocols: [ 'https' ]
    subscriptionRequired: m.key
    subscriptionKeyParameterNames: { header: 'api-key', query: 'subscription-key' }
  }
}]

resource chatOps 'Microsoft.ApiManagement/service/apis/operations@2025-09-01-preview' = [for (m, i) in modelApis: {
  parent: modelApi[i]
  name: 'chat-completions'
  properties: {
    displayName: 'chat-completions'
    method: 'POST'
    urlTemplate: '/deployments/{deployment-id}/chat/completions'
    templateParameters: [ { name: 'deployment-id', type: 'string', required: true } ]
  }
}]

resource modelPolicies 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = [for (m, i) in modelApis: {
  parent: modelApi[i]
  name: 'policy'
  properties: { format: 'rawxml', value: m.policy }
  dependsOn: [ bePool, beSafety, beFoundry, nvTenant ]
}]

// Third-party model provider with a literal key in the policy.
resource partnerApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'partner-llm'
  properties: { displayName: 'Partner LLM', path: 'partner-llm', protocols: [ 'https' ], subscriptionRequired: true }
}

resource partnerOp 'Microsoft.ApiManagement/service/apis/operations@2025-09-01-preview' = {
  parent: partnerApi
  name: 'chat'
  properties: { displayName: 'chat', method: 'POST', urlTemplate: '/v1/chat/completions' }
}

resource partnerPolicy 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = {
  parent: partnerApi
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: '<policies><inbound><base /><set-backend-service backend-id="partner-llm" /><set-header name="api-key" exists-action="override"><value>${fakeLiteralKey}</value></set-header></inbound><backend><base /></backend><outbound><base /></outbound><on-error><base /></on-error></policies>'
  }
  dependsOn: [ bePartner ]
}

// ---------- REST APIs (mocked) ----------
var ordersBody = '{"orders":[{"id":"1001","item":"widget","qty":3},{"id":"1002","item":"gadget","qty":1}]}'

resource ordersApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'orders-api'
  properties: { displayName: 'Orders API', path: 'orders', protocols: [ 'https' ], serviceUrl: 'https://orders.contoso.invalid', subscriptionRequired: true }
}

resource ordersList 'Microsoft.ApiManagement/service/apis/operations@2025-09-01-preview' = {
  parent: ordersApi
  name: 'list-orders'
  properties: { displayName: 'List orders', method: 'GET', urlTemplate: '/orders', description: 'List recent orders' }
}

resource ordersGet 'Microsoft.ApiManagement/service/apis/operations@2025-09-01-preview' = {
  parent: ordersApi
  name: 'get-order'
  properties: {
    displayName: 'Get order'
    method: 'GET'
    urlTemplate: '/orders/{id}'
    description: 'Get one order by id'
    templateParameters: [ { name: 'id', type: 'string', required: true } ]
  }
}

resource ordersPolicy 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = {
  parent: ordersApi
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: '<policies><inbound><base /><rate-limit-by-key calls="10" renewal-period="60" counter-key="@(context.Subscription?.Id ?? context.Request.IpAddress)" /><return-response><set-status code="200" reason="OK" /><set-header name="Content-Type" exists-action="override"><value>application/json</value></set-header><set-body>${ordersBody}</set-body></return-response></inbound><backend><base /></backend><outbound><base /></outbound><on-error><base /></on-error></policies>'
  }
}

resource invoicesApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'invoices-api'
  properties: { displayName: 'Invoices API', path: 'invoices', protocols: [ 'https' ], serviceUrl: 'https://invoices.contoso.invalid', subscriptionRequired: true }
}

resource invoicesOp 'Microsoft.ApiManagement/service/apis/operations@2025-09-01-preview' = {
  parent: invoicesApi
  name: 'list-invoices'
  properties: { displayName: 'List invoices', method: 'GET', urlTemplate: '/invoices' }
}

resource statusApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'public-status'
  properties: { displayName: 'Public status', path: 'status', protocols: [ 'https' ], subscriptionRequired: false }
}

resource statusOp 'Microsoft.ApiManagement/service/apis/operations@2025-09-01-preview' = {
  parent: statusApi
  name: 'status'
  properties: { displayName: 'status', method: 'GET', urlTemplate: '/' }
}

resource statusPolicy 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = {
  parent: statusApi
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: '<policies><inbound><base /><return-response><set-status code="200" reason="OK" /><set-body>ok</set-body></return-response></inbound><backend><base /></backend><outbound><base /></outbound><on-error><base /></on-error></policies>'
  }
}

// ---------- MCP servers ----------
resource ordersMcp 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'orders-mcp'
  properties: {
    type: 'mcp'
    displayName: 'Orders MCP'
    path: 'orders-mcp'
    protocols: [ 'https' ]
    subscriptionRequired: true
    #disable-next-line BCP037
    mcpTools: [
      { name: 'list_orders', description: 'List recent orders', operationId: ordersList.id }
      { name: 'get_order', description: 'Get one order by id', operationId: ordersGet.id }
    ]
  }
}

// Reads the response body: breaks MCP streaming.
resource ordersMcpPolicy 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = {
  parent: ordersMcp
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: '<policies><inbound><base /></inbound><backend><base /></backend><outbound><base /><set-variable name="audit" value="@(context.Response.Body.As&lt;string&gt;(preserveContent: true))" /></outbound><on-error><base /></on-error></policies>'
  }
}

resource learnMcp 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'learn-mcp'
  properties: {
    type: 'mcp'
    displayName: 'Microsoft Learn MCP'
    path: 'learn-mcp'
    protocols: [ 'https' ]
    subscriptionRequired: false
    #disable-next-line BCP037
    backendId: beLearn.name
    mcpProperties: { transportType: 'streamable' }
  }
}

// ---------- Products and subscriptions ----------
resource aiApps 'Microsoft.ApiManagement/service/products@2025-09-01-preview' = {
  parent: apim
  name: 'ai-apps'
  properties: { displayName: 'AI apps', subscriptionRequired: true, approvalRequired: false, state: 'published' }
}

resource legacyProduct 'Microsoft.ApiManagement/service/products@2025-09-01-preview' = {
  parent: apim
  name: 'legacy'
  properties: { displayName: 'Legacy apps', subscriptionRequired: true, approvalRequired: true, subscriptionsLimit: 10, state: 'published' }
}

@batchSize(1)
resource aiAppsApis 'Microsoft.ApiManagement/service/products/apiLinks@2025-09-01-preview' = [for api in [ 'azure-openai-team', 'orders-mcp' ]: {
  parent: aiApps
  name: api
  properties: { apiId: '${apim.id}/apis/${api}' }
  dependsOn: [ modelApi, ordersApi, ordersMcp ]
}]

@batchSize(1)
resource legacyApis 'Microsoft.ApiManagement/service/products/apiLinks@2025-09-01-preview' = [for api in [ 'azure-openai-legacy', 'partner-llm', 'invoices-api', 'orders-api' ]: {
  parent: legacyProduct
  name: api
  properties: { apiId: '${apim.id}/apis/${api}' }
  dependsOn: [ modelApi, partnerApi, invoicesApi, ordersApi, aiAppsApis ]
}]

resource subTeam 'Microsoft.ApiManagement/service/subscriptions@2025-09-01-preview' = {
  parent: apim
  name: 'team-a'
  properties: { displayName: 'Team A app', scope: aiApps.id, state: 'active', ownerId: '${apim.id}/users/1' }
}

resource subLegacy 'Microsoft.ApiManagement/service/subscriptions@2025-09-01-preview' = {
  parent: apim
  name: 'legacy-app'
  properties: { displayName: 'Legacy bot', scope: legacyProduct.id, state: 'active', allowTracing: true }
  dependsOn: [ subTeam ]
}

resource subAll 'Microsoft.ApiManagement/service/subscriptions@2025-09-01-preview' = {
  parent: apim
  name: 'all-apis-key'
  properties: { displayName: 'Shared key for everything', scope: '${apim.id}/apis', state: 'active' }
  dependsOn: [ subLegacy ]
}

resource subUnused 'Microsoft.ApiManagement/service/subscriptions@2025-09-01-preview' = {
  parent: apim
  name: 'old-pilot'
  properties: { displayName: 'Old pilot (unused)', scope: aiApps.id, state: 'active', ownerId: '${apim.id}/users/1' }
  dependsOn: [ subAll ]
}

// ---------- Platform features ----------
resource shgw 'Microsoft.ApiManagement/service/gateways@2024-05-01' = if (selfHostedGateway) {
  parent: apim
  name: 'factory-gw'
  properties: { locationData: { name: 'Factory floor (fictional)' }, description: 'Self-hosted gateway placeholder for the lab' }
}

resource shgwApi 'Microsoft.ApiManagement/service/gateways/apis@2024-05-01' = if (selfHostedGateway) {
  parent: shgw
  name: 'invoices-api'
  properties: {}
  dependsOn: [ invoicesApi ]
}

resource signup 'Microsoft.ApiManagement/service/portalsettings@2024-05-01' = {
  parent: apim
  name: 'signup'
  properties: { enabled: true, termsOfService: { enabled: false, consentRequired: false } }
}

resource appiLogger 'Microsoft.ApiManagement/service/loggers@2024-05-01' = {
  parent: apim
  name: 'appi'
  properties: { loggerType: 'applicationInsights', resourceId: appi.id, credentials: { instrumentationKey: appi.properties.InstrumentationKey } }
}

// All-APIs Application Insights logging with token metrics, but it also logs response bodies (breaks MCP streaming).
resource appiDiag 'Microsoft.ApiManagement/service/diagnostics@2024-05-01' = {
  parent: apim
  name: 'applicationinsights'
  properties: {
    loggerId: appiLogger.id
    alwaysLog: 'allErrors'
    sampling: { samplingType: 'fixed', percentage: 100 }
    metrics: true
    frontend: { response: { body: { bytes: 8192 } } }
  }
}

resource azmonLogger 'Microsoft.ApiManagement/service/loggers@2024-05-01' = {
  parent: apim
  name: 'azuremonitor'
  properties: { loggerType: 'azureMonitor', isBuffered: true }
}

// All-APIs Azure Monitor logging: without it, the diagnostic setting sends no gateway logs.
resource azmonDiag 'Microsoft.ApiManagement/service/diagnostics@2024-05-01' = {
  parent: apim
  name: 'azuremonitor'
  properties: {
    loggerId: azmonLogger.id
    alwaysLog: 'allErrors'
    sampling: { samplingType: 'fixed', percentage: 100 }
    frontend: { response: { body: { bytes: 0 } } }
  }
}

resource llmDiag 'Microsoft.ApiManagement/service/apis/diagnostics@2025-09-01-preview' = {
  parent: modelApi[0]
  name: 'azuremonitor'
  properties: {
    loggerId: azmonLogger.id
    alwaysLog: 'allErrors'
    sampling: { samplingType: 'fixed', percentage: 100 }
    #disable-next-line BCP037
    largeLanguageModel: {
      logs: 'enabled'
      requests: { messages: 'all', maxSizeInBytes: 262144 }
      responses: { messages: 'all', maxSizeInBytes: 262144 }
    }
  }
}
