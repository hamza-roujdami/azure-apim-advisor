// Lab REST backends that really answer: one App Service and one Container App. LAB ONLY.

param location string = resourceGroup().location

@description('Region for App Service. Set another region when the subscription has no quota in the main one.')
param webLocation string = location
param acaEnvName string

var suffix = substring(uniqueString(resourceGroup().id), 0, 5)
// App Service splits quoted commands, so the code is written to a file first.
var webStart = 'export PATH=/opt/python/3/bin:$PATH; echo $APP_CODE | base64 -d > /tmp/app.py; python3 /tmp/app.py'
var code = loadFileAsBase64('../agents/rest_app.py')
var runner = 'import base64,os;exec(base64.b64decode(os.environ["APP_CODE"]))'

resource acaEnv 'Microsoft.App/managedEnvironments@2024-03-01' existing = { name: acaEnvName }

resource plan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: 'plan-apimassess-${suffix}'
  location: webLocation
  kind: 'linux'
  sku: { name: 'B1' }
  properties: { reserved: true }
}

resource shipments 'Microsoft.Web/sites@2023-12-01' = {
  name: 'app-shipments-${suffix}'
  location: webLocation
  kind: 'app,linux'
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    siteConfig: {
      linuxFxVersion: 'PYTHON|3.12'
      appCommandLine: webStart
      alwaysOn: true
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      appSettings: [
        { name: 'APP_CODE', value: code }
        { name: 'APP_NAME', value: 'shipments' }
        { name: 'PORT', value: '8000' }
        { name: 'WEBSITES_PORT', value: '8000' }
      ]
    }
  }
}

resource inventory 'Microsoft.App/containerApps@2024-03-01' = {
  name: 'ca-inventory'
  location: location
  properties: {
    managedEnvironmentId: acaEnv.id
    configuration: { ingress: { external: true, targetPort: 8000 } }
    template: {
      containers: [
        {
          name: 'api'
          image: 'mcr.microsoft.com/azurelinux/base/python:3.12'
          command: [ 'python3', '-c', runner ]
          resources: { cpu: json('0.25'), memory: '0.5Gi' }
          env: [
            { name: 'APP_CODE', value: code }
            { name: 'APP_NAME', value: 'inventory' }
            { name: 'PORT', value: '8000' }
          ]
        }
      ]
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
}

output planId string = plan.id
output shipmentsHost string = shipments.properties.defaultHostName
output inventoryHost string = inventory.properties.configuration.ingress.fqdn
