@description('Azure region for backend Function Apps.')
param location string

@description('Short unique suffix for globally unique names.')
param suffix string

@description('Resource tags (SSC-01 inventory).')
param tags object

@description('Cosmos DB account endpoint URI.')
param cosmosEndpoint string

@description('Cosmos DB SQL database name.')
param databaseName string = 'neptune-healthcare'

@description('Entra tenant ID for EasyAuth and JWT verification.')
param tenantId string = tenant().tenantId

@description('Entra issuer URI for member OBO tokens (v2.0).')
param memberTokenIssuer string = '${environment().authentication.loginEndpoint}${tenant().tenantId}/v2.0'

@description('Expected audience of member OBO tokens.')
param memberTokenAudience string = 'api://az-payer-tools'

@description('Entra Application (client) ID GUID of az-payer-tools-api (emitted as aud in Entra v2.0 tokens).')
param toolsAppId string = ''

@description('Configured directory extension claim name carrying the member ID.')
param memberIdClaim string = 'member_id'

@description('Optional Entra Client ID of az-payer-functions-backend to enable EasyAuth (M2+).')
param functionsBackendClientId string = ''

@description('Optional APIM Managed Identity Object ID allowed by EasyAuth (M2+).')
param apimPrincipalId string = ''

@description('User-Assigned Managed Identity metadata for the three isolated Function Apps.')
param claimsIdentity object
param benefitsIdentity object
param appealsIdentity object

var storageAccountName = toLower('stazpayerfn${suffix}')
var storageBlobDataOwnerRoleId = 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'

var functionSpecs = [
  {
    key: 'claims'
    appName: 'func-azpayer-claims-${suffix}'
    planName: 'asp-azpayer-claims-${suffix}'
    deployContainer: 'deploy-claims'
    identityId: claimsIdentity.id
    identityPrincipalId: claimsIdentity.principalId
    identityClientId: claimsIdentity.clientId
    extraSettings: [
      { name: 'CLAIMS_CONTAINER', value: 'Claims' }
    ]
  }
  {
    key: 'benefits'
    appName: 'func-azpayer-benefits-${suffix}'
    planName: 'asp-azpayer-benefits-${suffix}'
    deployContainer: 'deploy-benefits'
    identityId: benefitsIdentity.id
    identityPrincipalId: benefitsIdentity.principalId
    identityClientId: benefitsIdentity.clientId
    extraSettings: [
      { name: 'MEMBERS_CONTAINER', value: 'Members' }
      { name: 'PLANS_CONTAINER', value: 'Plans' }
    ]
  }
  {
    key: 'appeals'
    appName: 'func-azpayer-appeals-${suffix}'
    planName: 'asp-azpayer-appeals-${suffix}'
    deployContainer: 'deploy-appeals'
    identityId: appealsIdentity.id
    identityPrincipalId: appealsIdentity.principalId
    identityClientId: appealsIdentity.clientId
    extraSettings: [
      { name: 'CLAIMS_CONTAINER', value: 'Claims' }
      { name: 'APPEALS_CONTAINER', value: 'Appeals' }
    ]
  }
]

// Operational Log Analytics + Application Insights (distinct from immutable audit LAW in M4).
resource opsWorkspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: 'law-azpayer-ops-${suffix}'
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

resource appInsights 'Microsoft.Insights/components@2020-02-02' = {
  name: 'appi-azpayer-ops-${suffix}'
  location: location
  tags: tags
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: opsWorkspace.id
  }
}

// Host & OneDeploy storage with shared keys disabled (SSC-03).
resource funcStorage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  tags: tags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    allowSharedKeyAccess: false
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: funcStorage
  name: 'default'
}

resource deployContainers 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = [
  for spec in functionSpecs: {
    parent: blobService
    name: spec.deployContainer
    properties: {
      publicAccess: 'None'
    }
  }
]

resource storageRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for spec in functionSpecs: {
    scope: funcStorage
    name: guid(funcStorage.id, spec.identityPrincipalId, storageBlobDataOwnerRoleId)
    properties: {
      roleDefinitionId: subscriptionResourceId(
        'Microsoft.Authorization/roleDefinitions',
        storageBlobDataOwnerRoleId
      )
      principalId: spec.identityPrincipalId
      principalType: 'ServicePrincipal'
    }
  }
]

// 3 separate Flex Consumption plans & Function Apps for per-tool least privilege (SSC-08).
resource plans 'Microsoft.Web/serverfarms@2024-04-01' = [
  for spec in functionSpecs: {
    name: spec.planName
    location: location
    tags: tags
    kind: 'functionapp'
    sku: {
      tier: 'FlexConsumption'
      name: 'FC1'
    }
    properties: {
      reserved: true
    }
  }
]

resource functionApps 'Microsoft.Web/sites@2024-04-01' = [
  for (spec, i) in functionSpecs: {
    name: spec.appName
    location: location
    tags: tags
    kind: 'functionapp,linux'
    identity: {
      type: 'UserAssigned'
      userAssignedIdentities: {
        '${spec.identityId}': {}
      }
    }
    properties: {
      serverFarmId: plans[i].id
      httpsOnly: true
      publicNetworkAccess: 'Enabled'
      siteConfig: {
        ftpsState: 'Disabled'
        minTlsVersion: '1.2'
        appSettings: concat(
          [
            { name: 'AzureWebJobsStorage__accountName', value: funcStorage.name }
            { name: 'AzureWebJobsStorage__credential', value: 'managedidentity' }
            { name: 'AzureWebJobsStorage__clientId', value: spec.identityClientId }
            { name: 'AZURE_CLIENT_ID', value: spec.identityClientId }
            { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appInsights.properties.ConnectionString }
            { name: 'COSMOS_ENDPOINT', value: cosmosEndpoint }
            { name: 'COSMOS_DATABASE', value: databaseName }
            { name: 'MEMBER_TOKEN_ISSUER', value: memberTokenIssuer }
            { name: 'MEMBER_TOKEN_AUDIENCE', value: empty(toolsAppId) ? memberTokenAudience : '${toolsAppId},${memberTokenAudience}' }
            { name: 'MEMBER_TOKEN_SCOPE', value: 'Tools.Invoke' }
            { name: 'MEMBER_ID_CLAIM', value: memberIdClaim }
          ],
          spec.extraSettings
        )
      }
      functionAppConfig: {
        deployment: {
          storage: {
            type: 'blobContainer'
            value: '${funcStorage.properties.primaryEndpoints.blob}${spec.deployContainer}'
            authentication: {
              type: 'UserAssignedIdentity'
              userAssignedIdentityResourceId: spec.identityId
            }
          }
        }
        scaleAndConcurrency: {
          maximumInstanceCount: 40
          instanceMemoryMB: 2048
        }
        runtime: {
          name: 'python'
          version: '3.12'
        }
      }
    }
    dependsOn: [
      deployContainers[i]
      storageRbac[i]
    ]
  }
]

// Platform EasyAuth: validates APIM Managed Identity token against api://az-payer-functions-backend.
resource easyAuth 'Microsoft.Web/sites/config@2024-04-01' = [
  for (spec, i) in functionSpecs: if (!empty(functionsBackendClientId)) {
    parent: functionApps[i]
    name: 'authsettingsV2'
    properties: {
      globalValidation: {
        requireAuthentication: true
        unauthenticatedClientAction: 'Return401'
      }
      identityProviders: {
        azureActiveDirectory: {
          enabled: true
          registration: {
            openIdIssuer: '${environment().authentication.loginEndpoint}${tenantId}/v2.0'
            clientId: functionsBackendClientId
          }
          validation: {
            allowedAudiences: [
              'api://az-payer-functions-backend'
              functionsBackendClientId
            ]
            defaultAuthorizationPolicy: empty(apimPrincipalId)
              ? {}
              : {
                  allowedPrincipals: {
                    identities: [apimPrincipalId]
                  }
                }
          }
        }
      }
    }
  }
]

output claimsFunctionAppName string = functionApps[0].name
output benefitsFunctionAppName string = functionApps[1].name
output appealsFunctionAppName string = functionApps[2].name
output claimsBaseUrl string = 'https://${functionApps[0].properties.defaultHostName}/api'
output benefitsBaseUrl string = 'https://${functionApps[1].properties.defaultHostName}/api'
output appealsBaseUrl string = 'https://${functionApps[2].properties.defaultHostName}/api'
output opsWorkspaceId string = opsWorkspace.id
output opsWorkspaceCustomerId string = opsWorkspace.properties.customerId
output appInsightsName string = appInsights.name
