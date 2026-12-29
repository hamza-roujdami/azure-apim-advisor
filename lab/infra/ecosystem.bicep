// Lab APIs that reach real backends in every way the assessment must recognise. LAB ONLY.
// Deploy once per API Management instance, after scenarios.bicep.

param apimName string
param shipmentsHost string
param inventoryHost string

@description('Adds one API that the other environments do not have, so the drift check has something real to find.')
param betaApi bool = false

var tail = '</inbound><backend><base /></backend><outbound><base /></outbound><on-error><base /></on-error></policies>'
// Fake credential inside a URL, as often found in real policies. Not a real secret.
var auditUrl = 'https://${shipmentsHost}/audit?code=labFakeUrlCode000'

resource apim 'Microsoft.ApiManagement/service@2024-05-01' existing = { name: apimName }

resource nvBilling 'Microsoft.ApiManagement/service/namedValues@2024-05-01' = {
  parent: apim
  name: 'billing-url'
  properties: { displayName: 'billing-url', secret: false, value: 'https://${shipmentsHost}/billing' }
}

resource nvCatalog 'Microsoft.ApiManagement/service/namedValues@2024-05-01' = {
  parent: apim
  name: 'catalog-host'
  properties: { displayName: 'catalog-host', secret: false, value: inventoryHost }
  dependsOn: [ nvBilling ]
}

resource beInventory 'Microsoft.ApiManagement/service/backends@2024-05-01' = {
  parent: apim
  name: 'inventory-app'
  properties: { url: 'https://${inventoryHost}', protocol: 'http' }
}

var apis = [
  { id: 'shipments-api', url: 'https://${shipmentsHost}', inbound: '' } // API service URL
  { id: 'inventory-api', url: null, inbound: '<set-backend-service backend-id="inventory-app" />' } // backend object
  { id: 'billing-api', url: null, inbound: '<set-backend-service base-url="{{billing-url}}" /><send-request mode="new" response-variable-name="audit" timeout="10" ignore-error="true"><set-url>${auditUrl}</set-url><set-method>GET</set-method></send-request>' } // URL in a named value, plus a side call
  { id: 'catalog-api', url: null, inbound: '<set-backend-service base-url="https://{{catalog-host}}/catalog" />' } // host in a named value
  { id: 'routing-api', url: null, inbound: '<set-backend-service base-url="@("https://" + "${inventoryHost}")" />' } // policy expression
]

resource api 'Microsoft.ApiManagement/service/apis@2024-05-01' = [for a in apis: {
  parent: apim
  name: a.id
  properties: { displayName: a.id, path: a.id, protocols: [ 'https' ], serviceUrl: a.url, subscriptionRequired: true }
}]

resource list 'Microsoft.ApiManagement/service/apis/operations@2024-05-01' = [for (a, i) in apis: {
  parent: api[i]
  name: 'list'
  properties: { displayName: 'List', method: 'GET', urlTemplate: '/items' }
}]

resource fail 'Microsoft.ApiManagement/service/apis/operations@2024-05-01' = {
  parent: api[0]
  name: 'fail'
  properties: { displayName: 'Backend error', method: 'GET', urlTemplate: '/fail' }
}

resource policy 'Microsoft.ApiManagement/service/apis/policies@2024-05-01' = [for (a, i) in apis: {
  parent: api[i]
  name: 'policy'
  properties: { format: 'rawxml', value: '<policies><inbound><base />${a.inbound}${tail}' }
  dependsOn: [ nvBilling, nvCatalog, beInventory ]
}]

resource beta 'Microsoft.ApiManagement/service/apis@2024-05-01' = if (betaApi) {
  parent: apim
  name: 'returns-beta'
  properties: { displayName: 'Returns (beta)', path: 'returns-beta', protocols: [ 'https' ], serviceUrl: 'https://${shipmentsHost}/returns', subscriptionRequired: true }
}

resource shipmentsMcp 'Microsoft.ApiManagement/service/apis@2025-09-01-preview' = {
  parent: apim
  name: 'shipments-mcp'
  properties: {
    type: 'mcp'
    displayName: 'Shipments MCP'
    path: 'shipments-mcp'
    protocols: [ 'https' ]
    subscriptionRequired: true
    #disable-next-line BCP037
    mcpTools: [ { name: 'list_shipments', description: 'List shipments', operationId: list[0].id } ]
  }
}

resource product 'Microsoft.ApiManagement/service/products@2024-05-01' = {
  parent: apim
  name: 'line-of-business'
  properties: { displayName: 'Line of business', subscriptionRequired: true, approvalRequired: true, state: 'published' }
}

@batchSize(1)
resource links 'Microsoft.ApiManagement/service/products/apiLinks@2024-05-01' = [for id in concat(map(apis, a => a.id), [ 'shipments-mcp' ]): {
  parent: product
  name: id
  properties: { apiId: '${apim.id}/apis/${id}' }
  dependsOn: [ api, shipmentsMcp ]
}]

resource keys 'Microsoft.ApiManagement/service/subscriptions@2024-05-01' = [for k in [ 'customer-portal', 'nightly-batch' ]: {
  parent: apim
  name: k
  properties: { displayName: k, scope: product.id, state: 'active' }
  dependsOn: [ links ]
}]
