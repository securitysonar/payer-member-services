@description('Azure region for Microsoft Foundry and ACR.')
param location string

@description('Short unique suffix for globally unique names.')
param suffix string

@description('Resource tags (SSC-01 inventory).')
param tags object

@description('User-Assigned Managed Identity for the Foundry Hosted Agent (SSC-08 least privilege).')
param agentIdentity object

@description('Model deployment name in Microsoft Foundry.')
param modelDeploymentName string = 'gpt-4.1'

@description('Model version in Microsoft Foundry.')
param modelVersion string = '2025-04-14'

@description('Model capacity (thousands of TPM) for GlobalStandard pay-per-token deployment.')
param modelCapacity int = 10

var acrName = toLower('acrazpayer${suffix}')
var foundryAccountName = 'foundry-azpayer-${suffix}'
var keyVaultName = 'kv-azpayer-${suffix}'
var projectName = 'neptune-healthcare'

// Role Definition IDs (strictly model inference + container pull + OBO vault read only, SSC-08).
var cognitiveServicesOpenAIUserRoleId = '5e0bd9bd-7b93-4f28-af87-19fc36ad61bd'
var acrPullRoleId = '7f951dda-4ed3-4680-a7ca-43fe172d538d'
var keyVaultSecretsUserRoleId = '4633458b-17de-408a-b874-0445c86b69e6'

// RBAC-only Key Vault holding the az-payer-agent-api OBO client credential (SSC-03).
// Required because Foundry Managed Agent Identity uses an internal FIC and Entra blocks
// FIC chaining (AADSTS700231). Zero raw secrets in container env vars or code.
resource oboVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: keyVaultName
  location: location
  tags: tags
  properties: {
    tenantId: tenant().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
    publicNetworkAccess: 'Enabled'
  }
}

resource agentVaultReadRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: oboVault
  name: guid(oboVault.id, agentIdentity.principalId, keyVaultSecretsUserRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      keyVaultSecretsUserRoleId
    )
    principalId: agentIdentity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Azure Container Registry for @sha256-pinned Hosted Agent images (SSC-03, SSC-13).
resource acr 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: acrName
  location: location
  tags: tags
  sku: {
    name: 'Basic'
  }
  properties: {
    adminUserEnabled: false
    publicNetworkAccess: 'Enabled'
  }
}

// Microsoft Foundry Account (AIServices, allowProjectManagement=true, disableLocalAuth=true).
resource foundryAccount 'Microsoft.CognitiveServices/accounts@2025-06-01' = {
  name: foundryAccountName
  location: location
  tags: tags
  kind: 'AIServices'
  sku: {
    name: 'S0'
  }
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    customSubDomainName: foundryAccountName
    allowProjectManagement: true
    disableLocalAuth: true
    publicNetworkAccess: 'Enabled'
  }
}

// Microsoft Foundry Project hosting the Hosted Agent.
resource foundryProject 'Microsoft.CognitiveServices/accounts/projects@2025-06-01' = {
  parent: foundryAccount
  name: projectName
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    displayName: 'Neptune Healthcare Member Services'
    description: 'Security Sonar Azure & Microsoft Foundry reference payer agent project.'
  }
}

// Pay-per-token Foundation Model deployment ($0 idle cost).
// Serialize after foundryProject to avoid CognitiveServices RequestConflict.
resource modelDeployment 'Microsoft.CognitiveServices/accounts/deployments@2025-06-01' = {
  parent: foundryAccount
  name: modelDeploymentName
  sku: {
    name: 'GlobalStandard'
    capacity: modelCapacity
  }
  properties: {
    model: {
      format: 'OpenAI'
      name: modelDeploymentName
      version: modelVersion
    }
  }
  dependsOn: [foundryProject]
}

// Least-privilege RBAC for Hosted Agent MI: ONLY model inference + ACR image pull (SSC-08).
// Zero permissions on APIM, Functions, Cosmos DB, or immutable Audit Storage.
resource agentOpenAiRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: foundryAccount
  name: guid(foundryAccount.id, agentIdentity.principalId, cognitiveServicesOpenAIUserRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      cognitiveServicesOpenAIUserRoleId
    )
    principalId: agentIdentity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource agentAcrPullRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: acr
  name: guid(acr.id, agentIdentity.principalId, acrPullRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      acrPullRoleId
    )
    principalId: agentIdentity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Foundry Project MI pulls Hosted Agent images from ACR and runs model inference inside the project.
resource projectAcrPullRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: acr
  name: guid(acr.id, foundryProject.name, acrPullRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      acrPullRoleId
    )
    principalId: foundryProject.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource projectOpenAiRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: foundryAccount
  name: guid(foundryAccount.id, foundryProject.name, cognitiveServicesOpenAIUserRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      cognitiveServicesOpenAIUserRoleId
    )
    principalId: foundryProject.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

output acrName string = acr.name
output acrLoginServer string = acr.properties.loginServer
output keyVaultName string = oboVault.name
output keyVaultUri string = oboVault.properties.vaultUri
output foundryAccountName string = foundryAccount.name
output foundryAccountResourceId string = foundryAccount.id
output foundryEndpoint string = foundryAccount.properties.endpoint
output foundryProjectName string = foundryProject.name
output foundryProjectResourceId string = foundryProject.id
output foundryProjectPrincipalId string = foundryProject.identity.principalId
output foundryProjectEndpoint string = 'https://${foundryAccountName}.services.ai.azure.com/api/projects/${projectName}'
output modelDeploymentName string = modelDeployment.name
