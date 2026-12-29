// Lab callers identified by their network: an App Service, a VM with its own public IP, and a VM behind a
// NAT gateway. LAB ONLY. Reads lab subscription keys to wire the callers; the assessment tool never does.

param location string = resourceGroup().location

@description('Region for App Service. Set another region when the subscription has no quota in the main one.')
param webLocation string = location
param planId string
param prodApim string
param devApim string
param vmSize string = 'Standard_B2ats_v2'
param adminUsername string = 'labadmin'

@description('Public SSH key. Inbound traffic is denied; the key is only required to create the VMs.')
param sshPublicKey string

var suffix = substring(uniqueString(resourceGroup().id), 0, 5)
// App Service splits quoted commands, so the code is written to a file first.
var webStart = 'export PATH=/opt/python/3/bin:$PATH; echo $APP_CODE | base64 -d > /tmp/app.py; python3 /tmp/app.py'
var code = loadFileAsBase64('../agents/rest_app.py')

resource prod 'Microsoft.ApiManagement/service@2024-05-01' existing = { name: prodApim }
resource dev 'Microsoft.ApiManagement/service@2024-05-01' existing = { name: devApim }
resource portalKey 'Microsoft.ApiManagement/service/subscriptions@2024-05-01' existing = { parent: prod, name: 'customer-portal' }
resource batchKey 'Microsoft.ApiManagement/service/subscriptions@2024-05-01' existing = { parent: prod, name: 'nightly-batch' }

var prodUrl = prod.properties.gatewayUrl
var devUrl = dev.properties.gatewayUrl

resource portal 'Microsoft.Web/sites@2023-12-01' = {
  name: 'app-portal-${suffix}'
  location: webLocation
  kind: 'app,linux'
  properties: {
    serverFarmId: planId
    httpsOnly: true
    siteConfig: {
      linuxFxVersion: 'PYTHON|3.12'
      appCommandLine: webStart
      alwaysOn: true
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      appSettings: [
        { name: 'APP_CODE', value: code }
        { name: 'APP_NAME', value: 'portal' }
        { name: 'PORT', value: '8000' }
        { name: 'WEBSITES_PORT', value: '8000' }
        { name: 'APIM_KEY', value: portalKey.listSecrets().primaryKey }
        { name: 'CALL_URLS', value: '${prodUrl}/shipments-api/items,${prodUrl}/inventory-api/items,${prodUrl}/catalog-api/items,${prodUrl}/routing-api/items' }
      ]
    }
  }
}

resource nsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: 'nsg-callers'
  location: location
  properties: {
    securityRules: [
      { name: 'deny-inbound', properties: { priority: 100, direction: 'Inbound', access: 'Deny', protocol: '*', sourceAddressPrefix: '*', sourcePortRange: '*', destinationAddressPrefix: '*', destinationPortRange: '*' } }
    ]
  }
}

resource pips 'Microsoft.Network/publicIPAddresses@2024-05-01' = [for n in [ 'pip-batch', 'pip-nat' ]: {
  name: n
  location: location
  sku: { name: 'Standard' }
  properties: { publicIPAllocationMethod: 'Static' }
}]

resource nat 'Microsoft.Network/natGateways@2024-05-01' = {
  name: 'nat-callers'
  location: location
  sku: { name: 'Standard' }
  properties: { publicIpAddresses: [ { id: pips[1].id } ] }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: 'vnet-callers'
  location: location
  properties: {
    addressSpace: { addressPrefixes: [ '10.50.0.0/16' ] }
    subnets: [
      { name: 'snet-batch', properties: { addressPrefix: '10.50.1.0/28', networkSecurityGroup: { id: nsg.id } } }
      { name: 'snet-nat', properties: { addressPrefix: '10.50.2.0/28', networkSecurityGroup: { id: nsg.id }, natGateway: { id: nat.id } } }
    ]
  }
}

var vmNames = [ 'vm-batch', 'vm-monitor' ]
var urls = [ '${prodUrl}/billing-api/items,${prodUrl}/shipments-api/fail', '${prodUrl}/status/,${devUrl}/status/' ]
// vm-batch also calls one open API without a key, so the caller can only be named by its IP.
var openUrls = [ '${devUrl}/status/', '' ]

resource nics 'Microsoft.Network/networkInterfaces@2024-05-01' = [for i in range(0, 2): {
  name: 'nic-${i}'
  location: location
  properties: {
    ipConfigurations: [
      {
        name: 'ip'
        properties: {
          subnet: { id: vnet.properties.subnets[i].id }
          publicIPAddress: i == 0 ? { id: pips[0].id } : null
        }
      }
    ]
  }
}]

resource vm 'Microsoft.Compute/virtualMachines@2024-07-01' = [for i in range(0, 2): {
  name: vmNames[i]
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    hardwareProfile: { vmSize: vmSize }
    storageProfile: {
      imageReference: { publisher: 'Canonical', offer: 'ubuntu-24_04-lts', sku: 'server', version: 'latest' }
      osDisk: { createOption: 'FromImage', deleteOption: 'Delete', managedDisk: { storageAccountType: 'StandardSSD_LRS' } }
    }
    osProfile: {
      computerName: vmNames[i]
      adminUsername: adminUsername
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: { publicKeys: [ { path: '/home/${adminUsername}/.ssh/authorized_keys', keyData: sshPublicKey } ] }
      }
      customData: base64(join([
        '#!/bin/bash'
        'cat > /etc/cron.d/lab-calls <<"EOF"'
        '* * * * * root for u in $(echo "${urls[i]}" | tr "," " "); do curl -s -m 20 -o /dev/null -H "Ocp-Apim-Subscription-Key: ${i == 0 ? batchKey.listSecrets().primaryKey : ''}" "$u"; done; [ -z "${openUrls[i]}" ] || curl -s -m 20 -o /dev/null "${openUrls[i]}"'
        'EOF'
      ], '\n'))
    }
    networkProfile: { networkInterfaces: [ { id: nics[i].id, properties: { deleteOption: 'Delete' } } ] }
  }
}]

output monitorIdentity string = vm[1].identity.principalId
