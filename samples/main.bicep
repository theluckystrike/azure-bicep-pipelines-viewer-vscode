targetScope = 'resourceGroup'

param location string = 'eastus'
param adminPassword string = 'P@ssw0rdDemo123'

@secure()
param keyVaultSecret string

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: 'acmepaystorage01'
  location: location
  properties: {
    allowBlobPublicAccess: true
    minimumTlsVersion: 'TLS1_0'
    supportsHttpsTrafficOnly: false
    publicNetworkAccess: 'Enabled'
  }
}

resource webNsg 'Microsoft.Network/networkSecurityGroups@2023-09-01' = {
  name: 'acme-web-nsg'
  location: location
  properties: {
    securityRules: [
      {
        name: 'AllowAllInbound'
        properties: {
          sourceAddressPrefix: '0.0.0.0/0'
        }
      }
    ]
  }
}

module appSvc './modules/webapp.bicep' = {
  name: 'deploy-webapp'
}

output storageId string = storage.id
