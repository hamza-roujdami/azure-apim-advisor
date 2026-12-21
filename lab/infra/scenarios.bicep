// Lab scenarios: configure one APIM instance as dev (messy), uat (partial) or prod (hardened).
// LAB ONLY. All names are fictional. Fake keys are not real credentials.

@allowed(['dev', 'uat', 'prod'])
param env string
param apimName string
param aiName string
param kvName string
param appiName string

var isDev = env == 'dev'
var isUat = env == 'uat'
var isProd = env == 'prod'
var fakeLiteralKey = 'sk-contosolabfake0000000000000000000000'
var fakePartnerKey = 'Q29udG9zb0xhYkZha2VQYXJ0bmVyS2V5MDAwMDAwMDAwMDAwMDAwMA==' // fake value to trigger detection, not a credential gitleaks:allow

resource apim 'Microsoft.ApiManagement/service@2024-05-01' existing = { name: apimName }
resource ai 'Microsoft.CognitiveServices/accounts@2024-10-01' existing = { name: aiName }
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' existing = { name: kvName }
resource appi 'Microsoft.Insights/components@2020-02-02' existing = { name: appiName }

// ---------- Named values ----------
resource nvPartnerPlain 'Microsoft.ApiManagement/service/namedValues@2025-09-01-preview' = if (isDev) {
  parent: apim
  name: 'partner-llm-key'
  properties: { displayName: 'partner-llm-key', secret: false, value: fakePartnerKey }
}

resource nvPartnerKv 'Microsoft.ApiManagement/service/namedValues@2025-09-01-preview' = if (!isDev) {
  parent: apim
  name: 'partner-llm-key'
  properties: {
    displayName: 'partner-llm-key'
    secret: true
    keyVault: { secretIdentifier: '${kv.properties.vaultUri}secrets/partner-llm-key' }
  }
}

resource nvFoundryKey 'Microsoft.ApiManagement/service/namedValues@2025-09-01-preview' = if (isDev) {
  parent: apim
  name: 'foundry-key'
  properties: { displayName: 'foundry-key', secret: true, value: 'fake-foundry-key-not-real-0000000000' }
}

resource nvTenant 'Microsoft.ApiManagement/service/namedValues@2025-09-01-preview' = {
  parent: apim
  name: 'tenant-id'
  properties: { displayName: 'tenant-id', secret: false, value: tenant().tenantId }
}

// ---------- Backends ----------
resource beFoundry 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = {
  parent: apim
  name: 'foundry-openai-endpoint'
  properties: {
    url: '${ai.properties.endpoint}openai'
    protocol: 'http'
    credentials: isDev ? { header: { 'api-key': [ '{{foundry-key}}' ] } } : {}
    circuitBreaker: isProd ? {
      rules: [
        {
          name: 'model-errors'
          failureCondition: { count: 3, interval: 'PT1M', statusCodeRanges: [ { min: 429, max: 429 }, { min: 500, max: 599 } ] }
          tripDuration: 'PT1M'
          acceptRetryAfter: true
        }
      ]
    } : null
  }
  dependsOn: [ nvFoundryKey ]
}

resource beFoundry2 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = if (isProd) {
  parent: apim
  name: 'foundry-openai-endpoint-2'
  properties: {
    url: '${ai.properties.endpoint}openai'
    protocol: 'http'
    circuitBreaker: {
      rules: [
        {
          name: 'model-errors'
          failureCondition: { count: 3, interval: 'PT1M', statusCodeRanges: [ { min: 429, max: 429 }, { min: 500, max: 599 } ] }
          tripDuration: 'PT1M'
          acceptRetryAfter: true
        }
      ]
    }
  }
}

resource bePool 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = if (isProd) {
  parent: apim
  name: 'foundry-pool'
  properties: {
    type: 'Pool'
    pool: {
      services: [
        { id: beFoundry.id, priority: 1 }
        { id: beFoundry2.id, priority: 2 }
      ]
    }
  }
}

resource beSafety 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = if (isProd) {
  parent: apim
  name: 'content-safety-backend'
  properties: {
    url: ai.properties.endpoint
    protocol: 'http'
    credentials: {
      #disable-next-line BCP037
      managedIdentity: { resource: 'https://cognitiveservices.azure.com' }
    }
  }
}

resource bePartner 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = if (!isUat) {
  parent: apim
  name: 'partner-llm'
  properties: {
    url: 'https://compass-llm.contoso.invalid/v1'
    protocol: 'http'
    credentials: isDev ? { header: { 'api-key': [ fakeLiteralKey ] } } : { header: { 'api-key': [ '{{partner-llm-key}}' ] } }
  }
  dependsOn: [ nvPartnerKv, nvPartnerPlain ]
}

resource beLearn 'Microsoft.ApiManagement/service/backends@2025-09-01-preview' = {
  parent: apim
  name: 'learn-mcp-backend'
  properties: { url: 'https://learn.microsoft.com/api', protocol: 'http' }
}

// ---------- Model API (Azure OpenAI dialect, Foundry backend) ----------
var devModelPolicy = '''
<policies>
  <inbound>
    <base />
    <set-backend-service backend-id="foundry-openai-endpoint" />
  </inbound>
  <backend><base /></backend>
  <outbound><base /></outbound>
  <on-error><base /></on-error>
</policies>'''

var uatModelPolicy = '''
<policies>
  <inbound>
    <base />
    <set-backend-service backend-id="foundry-openai-endpoint" />
    <authentication-managed-identity resource="https://cognitiveservices.azure.com" />
    <llm-token-limit counter-key="@(context.Subscription.Id)" tokens-per-minute="2000" estimate-prompt-tokens="false" remaining-tokens-header-name="x-remaining-tokens" />
    <llm-emit-token-metric namespace="llm-metrics">
      <dimension name="API ID" />
      <dimension name="Subscription ID" />
    </llm-emit-token-metric>
  </inbound>
  <backend><base /></backend>
  <outbound><base /></outbound>
  <on-error><base /></on-error>
</policies>'''

var prodModelPolicy = '''
<policies>
  <inbound>
    <base />
    <validate-azure-ad-token tenant-id="{{tenant-id}}" output-token-variable-name="jwt">
      <audiences>
        <audience>https://cognitiveservices.azure.com</audience>
      </audiences>
    </validate-azure-ad-token>
    <set-backend-service backend-id="foundry-pool" />
    <authentication-managed-identity resource="https://cognitiveservices.azure.com" />
    <llm-token-limit counter-key="@(((Jwt)context.Variables["jwt"]).Claims.GetValueOrDefault("appid", "unknown"))" tokens-per-minute="5000" estimate-prompt-tokens="false" remaining-tokens-header-name="x-remaining-tokens" />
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

resource modelApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'azure-openai'
  properties: {
    displayName: 'Azure OpenAI'
    path: 'openai'
    protocols: [ 'https' ]
    subscriptionRequired: !isProd
    subscriptionKeyParameterNames: { header: 'api-key', query: 'subscription-key' }
  }
}

resource modelOps 'Microsoft.ApiManagement/service/apis/operations@2025-09-01-preview' = [for op in [
  { name: 'chat-completions', urlTemplate: '/deployments/{deployment-id}/chat/completions' }
  { name: 'embeddings', urlTemplate: '/deployments/{deployment-id}/embeddings' }
]: {
  parent: modelApi
  name: op.name
  properties: {
    displayName: op.name
    method: 'POST'
    urlTemplate: op.urlTemplate
    templateParameters: [ { name: 'deployment-id', type: 'string', required: true } ]
  }
}]

resource modelPolicy 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = {
  parent: modelApi
  name: 'policy'
  properties: { format: 'rawxml', value: isDev ? devModelPolicy : (isUat ? uatModelPolicy : prodModelPolicy) }
  dependsOn: [ beFoundry, bePool, beSafety, nvTenant ]
}

// ---------- Partner model API (third-party provider, dev and prod only) ----------
resource partnerApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = if (!isUat) {
  parent: apim
  name: 'partner-llm'
  properties: {
    displayName: 'Partner LLM'
    path: 'partner-llm'
    protocols: [ 'https' ]
    subscriptionRequired: true
  }
}

resource partnerOp 'Microsoft.ApiManagement/service/apis/operations@2025-09-01-preview' = if (!isUat) {
  parent: partnerApi
  name: 'chat'
  properties: { displayName: 'chat', method: 'POST', urlTemplate: '/v1/chat/completions' }
}

resource partnerPolicy 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = if (!isUat) {
  parent: partnerApi
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: isDev ? '<policies><inbound><base /><set-backend-service backend-id="partner-llm" /><set-header name="api-key" exists-action="override"><value>${fakeLiteralKey}</value></set-header></inbound><backend><base /></backend><outbound><base /></outbound><on-error><base /></on-error></policies>' : '<policies><inbound><base /><validate-azure-ad-token tenant-id="{{tenant-id}}"><audiences><audience>https://cognitiveservices.azure.com</audience></audiences></validate-azure-ad-token><set-backend-service backend-id="partner-llm" /><llm-token-limit counter-key="@(context.Request.IpAddress)" tokens-per-minute="1000" estimate-prompt-tokens="true" /></inbound><backend><base /></backend><outbound><base /></outbound><on-error><base /></on-error></policies>'
  }
  dependsOn: [ bePartner, nvTenant ]
}

// ---------- REST APIs (mocked, no backend needed) ----------
var ordersPolicy = isDev ? '''
<policies>
  <inbound>
    <base />
    <return-response>
      <set-status code="200" reason="OK" />
      <set-header name="Content-Type" exists-action="override"><value>application/json</value></set-header>
      <set-body>{"orders":[{"id":"1001","item":"widget","qty":3},{"id":"1002","item":"gadget","qty":1}]}</set-body>
    </return-response>
  </inbound>
  <backend><base /></backend>
  <outbound><base /></outbound>
  <on-error><base /></on-error>
</policies>''' : '''
<policies>
  <inbound>
    <base />
    <rate-limit-by-key calls="10" renewal-period="60" counter-key="@(context.Subscription?.Id ?? context.Request.IpAddress)" />
    <return-response>
      <set-status code="200" reason="OK" />
      <set-header name="Content-Type" exists-action="override"><value>application/json</value></set-header>
      <set-body>{"orders":[{"id":"1001","item":"widget","qty":3},{"id":"1002","item":"gadget","qty":1}]}</set-body>
    </return-response>
  </inbound>
  <backend><base /></backend>
  <outbound><base /></outbound>
  <on-error><base /></on-error>
</policies>'''

resource ordersApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'orders-api'
  properties: {
    displayName: 'Orders API'
    path: 'orders'
    protocols: [ 'https' ]
    serviceUrl: 'https://orders.contoso.invalid'
    subscriptionRequired: true
  }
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

resource ordersPolicyRes 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = {
  parent: ordersApi
  name: 'policy'
  properties: { format: 'rawxml', value: ordersPolicy }
}

resource statusApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = if (isDev) {
  parent: apim
  name: 'public-status'
  properties: {
    displayName: 'Public status'
    path: 'status'
    protocols: [ 'https' ]
    subscriptionRequired: false
  }
}

resource statusOp 'Microsoft.ApiManagement/service/apis/operations@2025-09-01-preview' = if (isDev) {
  parent: statusApi
  name: 'status'
  properties: { displayName: 'status', method: 'GET', urlTemplate: '/' }
}

resource statusPolicy 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = if (isDev) {
  parent: statusApi
  name: 'policy'
  properties: {
    format: 'rawxml'
    value: '<policies><inbound><base /><return-response><set-status code="200" reason="OK" /><set-body>ok</set-body></return-response></inbound><backend><base /></backend><outbound><base /></outbound><on-error><base /></on-error></policies>'
  }
}

resource invoicesApi 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = if (isProd) {
  parent: apim
  name: 'invoices-api'
  properties: {
    displayName: 'Invoices API'
    path: 'invoices'
    protocols: [ 'https' ]
    serviceUrl: 'https://invoices.contoso.invalid'
    subscriptionRequired: true
  }
}

resource invoicesOp 'Microsoft.ApiManagement/service/apis/operations@2025-09-01-preview' = if (isProd) {
  parent: invoicesApi
  name: 'list-invoices'
  properties: { displayName: 'List invoices', method: 'GET', urlTemplate: '/invoices' }
}

// ---------- MCP servers ----------
var mcpPolicy = isDev ? '''
<policies>
  <inbound><base /></inbound>
  <backend><base /></backend>
  <outbound>
    <base />
    <set-variable name="audit" value="@(context.Response.Body.As<string>(preserveContent: true))" />
  </outbound>
  <on-error><base /></on-error>
</policies>''' : (isUat ? '''
<policies>
  <inbound>
    <base />
    <rate-limit-by-key calls="30" renewal-period="60" counter-key="@(context.Subscription?.Id ?? context.Request.IpAddress)" />
  </inbound>
  <backend><base /></backend>
  <outbound><base /></outbound>
  <on-error><base /></on-error>
</policies>''' : '''
<policies>
  <inbound>
    <base />
    <validate-azure-ad-token tenant-id="{{tenant-id}}"><audiences><audience>https://cognitiveservices.azure.com</audience></audiences></validate-azure-ad-token>
    <rate-limit-by-key calls="30" renewal-period="60" counter-key="@(context.Request.IpAddress)" />
  </inbound>
  <backend><base /></backend>
  <outbound><base /></outbound>
  <on-error><base /></on-error>
</policies>''')

resource ordersMcp 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'orders-mcp'
  properties: {
    type: 'mcp'
    displayName: 'Orders MCP'
    path: 'orders-mcp'
    protocols: [ 'https' ]
    subscriptionRequired: !isProd
    #disable-next-line BCP037
    mcpTools: [
      { name: 'list_orders', description: 'List recent orders', operationId: ordersList.id }
      { name: 'get_order', description: 'Get one order by id', operationId: ordersGet.id }
    ]
  }
}

resource ordersMcpPolicy 'Microsoft.ApiManagement/service/apis/policies@2025-09-01-preview' = {
  parent: ordersMcp
  name: 'policy'
  properties: { format: 'rawxml', value: mcpPolicy }
  dependsOn: [ nvTenant ]
}

resource learnMcp 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = if (!isProd) {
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
resource product 'Microsoft.ApiManagement/service/products@2025-09-01-preview' = {
  parent: apim
  name: 'ai-apps'
  properties: {
    displayName: 'AI apps'
    subscriptionRequired: true
    approvalRequired: !isDev
    subscriptionsLimit: isDev ? null : 10
    state: 'published'
  }
}

resource productApis 'Microsoft.ApiManagement/service/products/apiLinks@2025-09-01-preview' = [for api in [ 'azure-openai', 'orders-api', 'orders-mcp' ]: {
  parent: product
  name: api
  properties: { apiId: '${apim.id}/apis/${api}' }
  dependsOn: [ modelApi, ordersApi, ordersMcp ]
}]

resource subTeam 'Microsoft.ApiManagement/service/subscriptions@2025-09-01-preview' = {
  parent: apim
  name: 'team-a'
  properties: {
    displayName: 'Team A app'
    scope: product.id
    state: 'active'
    ownerId: isDev ? null : '${apim.id}/users/1'
    allowTracing: isDev
  }
}

resource subAll 'Microsoft.ApiManagement/service/subscriptions@2025-09-01-preview' = if (isDev) {
  parent: apim
  name: 'all-apis-key'
  properties: {
    displayName: 'Shared key for everything'
    scope: '${apim.id}/apis'
    state: 'active'
  }
}

// ---------- Platform features ----------
resource shgw 'Microsoft.ApiManagement/service/gateways@2024-05-01' = if (isDev) {
  parent: apim
  name: 'factory-gw'
  properties: {
    locationData: { name: 'Factory floor (fictional)' }
    description: 'Self-hosted gateway placeholder for the lab'
  }
}

resource shgwApi 'Microsoft.ApiManagement/service/gateways/apis@2024-05-01' = if (isDev) {
  parent: shgw
  name: 'orders-api'
  properties: {}
  dependsOn: [ ordersApi ]
}

resource signup 'Microsoft.ApiManagement/service/portalsettings@2024-05-01' = if (isDev) {
  parent: apim
  name: 'signup'
  properties: {
    enabled: true
    termsOfService: { enabled: false, consentRequired: false }
  }
}

resource appiLogger 'Microsoft.ApiManagement/service/loggers@2024-05-01' = if (isDev) {
  parent: apim
  name: 'appi'
  properties: {
    loggerType: 'applicationInsights'
    resourceId: appi.id
    credentials: { instrumentationKey: appi.properties.InstrumentationKey }
  }
}

resource devDiag 'Microsoft.ApiManagement/service/diagnostics@2024-05-01' = if (isDev) {
  parent: apim
  name: 'applicationinsights'
  properties: {
    loggerId: appiLogger.id
    alwaysLog: 'allErrors'
    sampling: { samplingType: 'fixed', percentage: 100 }
    frontend: { response: { body: { bytes: 8192 } } }
  }
}

resource azmonLogger 'Microsoft.ApiManagement/service/loggers@2024-05-01' = if (isProd) {
  parent: apim
  name: 'azuremonitor'
  properties: { loggerType: 'azureMonitor', isBuffered: true }
}

// All-APIs Azure Monitor logging. Without it, a diagnostic setting sends no gateway logs (uat keeps that gap on purpose).
resource prodAllApisDiag 'Microsoft.ApiManagement/service/diagnostics@2024-05-01' = if (isProd) {
  parent: apim
  name: 'azuremonitor'
  properties: {
    loggerId: azmonLogger.id
    alwaysLog: 'allErrors'
    sampling: { samplingType: 'fixed', percentage: 100 }
    frontend: { response: { body: { bytes: 0 } } }
  }
}

resource prodLlmDiag 'Microsoft.ApiManagement/service/apis/diagnostics@2025-09-01-preview' = if (isProd) {
  parent: modelApi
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
