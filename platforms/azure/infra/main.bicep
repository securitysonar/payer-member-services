targetScope = 'resourceGroup'

@description('Azure region for all resources (default: eastus2).')
param location string = resourceGroup().location

@description('Named owner tag for SSC-01 inventory.')
param owner string = 'security-sonar'

@description('Agency scope tag for SSC-01 inventory.')
param agencyScope string = '3'

@description('Cosmos DB SQL database name.')
param databaseName string = 'neptune-healthcare'

@description('Optional operator Entra object ID for Cosmos DB seeding.')
param deployerPrincipalId string = ''

@description('Configured directory extension claim name carrying member ID.')
param memberIdClaim string = 'member_id'

@description('Expected audience of member OBO tokens.')
param memberTokenAudience string = 'api://az-payer-tools'

@description('Entra Application (client) ID GUID of az-payer-tools-api (emitted as aud in Entra v2.0 tokens).')
param toolsAppId string = ''

@description('Optional Entra Client ID of az-payer-functions-backend for EasyAuth (M2+).')
param functionsBackendClientId string = ''

@description('Expected audience for backend Functions EasyAuth.')
param functionsBackendAudience string = 'api://az-payer-functions-backend'

@description('APIM SKU (BasicV2 in v1; StandardV2 in v2 for VNet/Private Endpoints).')
@allowed(['BasicV2', 'StandardV2'])
param apimSku string = 'BasicV2'

@description('Deploy APIM AI Gateway / MCP server module (set false for M1-only data/backend deploys).')
param deployGateway bool = true

@description('Deploy Microsoft Foundry account, project, model, and ACR (M3+).')
param deployFoundry bool = true

@description('Deploy immutable WORM audit storage, Audit LAW, and APIM Diagnostic Settings (M4+).')
param deployAudit bool = true

@description('WORM time-based retention in days (unlocked in dev; lock in production).')
@minValue(1)
param wormRetentionDays int = 1

@description('Foundry model deployment name.')
param modelDeploymentName string = 'gpt-4.1'

@description('APIM publisher email.')
param publisherEmail string = 'apim-admin@example.com'

var suffix = take(uniqueString(resourceGroup().id), 8)
var commonTags = {
  workload: 'az-payer-member-services'
  owner: owner
  agencyScope: agencyScope
  managedBy: 'bicep'
}

// Three isolated User-Assigned Managed Identities (one per Function App, SSC-08).
resource miClaims 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'mi-func-claims-${suffix}'
  location: location
  tags: commonTags
}

resource miBenefits 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'mi-func-benefits-${suffix}'
  location: location
  tags: commonTags
}

resource miAppeals 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'mi-func-appeals-${suffix}'
  location: location
  tags: commonTags
}

// Dedicated User-Assigned Managed Identity for APIM backend hop (assigned Gateway.Invoke role).
resource miApim 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'mi-apim-${suffix}'
  location: location
  tags: commonTags
}

// Dedicated User-Assigned Managed Identity for Foundry Hosted Agent (model + ACR pull only, SSC-08).
resource miAgent 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'mi-agent-${suffix}'
  location: location
  tags: commonTags
}

module data 'modules/data.bicep' = {
  name: 'deploy-data'
  params: {
    location: location
    suffix: suffix
    tags: commonTags
    databaseName: databaseName
    claimsPrincipalId: miClaims.properties.principalId
    benefitsPrincipalId: miBenefits.properties.principalId
    appealsPrincipalId: miAppeals.properties.principalId
    deployerPrincipalId: deployerPrincipalId
  }
}

module backend 'modules/backend.bicep' = {
  name: 'deploy-backend'
  params: {
    location: location
    suffix: suffix
    tags: commonTags
    cosmosEndpoint: data.outputs.cosmosEndpoint
    databaseName: databaseName
    memberTokenAudience: memberTokenAudience
    toolsAppId: toolsAppId
    memberIdClaim: memberIdClaim
    functionsBackendClientId: functionsBackendClientId
    apimPrincipalId: miApim.properties.principalId
    claimsIdentity: {
      id: miClaims.id
      principalId: miClaims.properties.principalId
      clientId: miClaims.properties.clientId
    }
    benefitsIdentity: {
      id: miBenefits.id
      principalId: miBenefits.properties.principalId
      clientId: miBenefits.properties.clientId
    }
    appealsIdentity: {
      id: miAppeals.id
      principalId: miAppeals.properties.principalId
      clientId: miAppeals.properties.clientId
    }
  }
}

module gateway 'modules/gateway.bicep' = if (deployGateway) {
  name: 'deploy-gateway'
  params: {
    location: location
    suffix: suffix
    tags: commonTags
    publisherEmail: publisherEmail
    apimSku: apimSku
    memberTokenAudience: memberTokenAudience
    toolsAppId: toolsAppId
    memberIdClaim: memberIdClaim
    functionsBackendAudience: functionsBackendAudience
    apimIdentity: {
      id: miApim.id
      principalId: miApim.properties.principalId
      clientId: miApim.properties.clientId
    }
    claimsBaseUrl: backend.outputs.claimsBaseUrl
    benefitsBaseUrl: backend.outputs.benefitsBaseUrl
    appealsBaseUrl: backend.outputs.appealsBaseUrl
  }
}

module foundry 'modules/foundry.bicep' = if (deployFoundry) {
  name: 'deploy-foundry'
  params: {
    location: location
    suffix: suffix
    tags: commonTags
    modelDeploymentName: modelDeploymentName
    agentIdentity: {
      id: miAgent.id
      principalId: miAgent.properties.principalId
      clientId: miAgent.properties.clientId
    }
  }
}

module audit 'modules/audit.bicep' = if (deployAudit && deployGateway) {
  name: 'deploy-audit'
  params: {
    location: location
    suffix: suffix
    tags: commonTags
    apimName: gateway!.outputs.apimName
    wormRetentionDays: wormRetentionDays
    auditorPrincipalId: deployerPrincipalId
  }
}

output cosmosEndpoint string = data.outputs.cosmosEndpoint
output cosmosAccountName string = data.outputs.cosmosAccountName
output databaseName string = data.outputs.databaseName
output claimsFunctionAppName string = backend.outputs.claimsFunctionAppName
output benefitsFunctionAppName string = backend.outputs.benefitsFunctionAppName
output appealsFunctionAppName string = backend.outputs.appealsFunctionAppName
output claimsBaseUrl string = backend.outputs.claimsBaseUrl
output benefitsBaseUrl string = backend.outputs.benefitsBaseUrl
output appealsBaseUrl string = backend.outputs.appealsBaseUrl
output opsWorkspaceId string = backend.outputs.opsWorkspaceId
output opsWorkspaceCustomerId string = backend.outputs.opsWorkspaceCustomerId
output apimPrincipalId string = miApim.properties.principalId
output agentPrincipalId string = miAgent.properties.principalId
output agentClientId string = miAgent.properties.clientId
output apimName string = deployGateway ? gateway!.outputs.apimName : ''
output gatewayUrl string = deployGateway ? gateway!.outputs.gatewayUrl : ''
output mcpEndpointUrl string = deployGateway ? gateway!.outputs.mcpEndpointUrl : ''
output acrName string = deployFoundry ? foundry!.outputs.acrName : ''
output acrLoginServer string = deployFoundry ? foundry!.outputs.acrLoginServer : ''
output keyVaultName string = deployFoundry ? foundry!.outputs.keyVaultName : ''
output keyVaultUri string = deployFoundry ? foundry!.outputs.keyVaultUri : ''
output foundryAccountName string = deployFoundry ? foundry!.outputs.foundryAccountName : ''
output foundryAccountResourceId string = deployFoundry ? foundry!.outputs.foundryAccountResourceId : ''
output foundryEndpoint string = deployFoundry ? foundry!.outputs.foundryEndpoint : ''
output foundryProjectName string = deployFoundry ? foundry!.outputs.foundryProjectName : ''
output foundryProjectResourceId string = deployFoundry ? foundry!.outputs.foundryProjectResourceId : ''
output foundryProjectPrincipalId string = deployFoundry ? foundry!.outputs.foundryProjectPrincipalId : ''
output foundryProjectEndpoint string = deployFoundry ? foundry!.outputs.foundryProjectEndpoint : ''
output modelDeploymentName string = deployFoundry ? foundry!.outputs.modelDeploymentName : ''
output auditStorageAccountName string = (deployAudit && deployGateway) ? audit!.outputs.auditStorageAccountName : ''
output auditBlobEndpoint string = (deployAudit && deployGateway) ? audit!.outputs.auditBlobEndpoint : ''
output auditWorkspaceId string = (deployAudit && deployGateway) ? audit!.outputs.auditWorkspaceId : ''
