@description('Azure region for Cosmos DB.')
param location string

@description('Short unique suffix for globally unique names.')
param suffix string

@description('Resource tags (SSC-01 inventory).')
param tags object

@description('Cosmos DB SQL database name.')
param databaseName string = 'neptune-healthcare'

@description('Principal ID of mi-func-claims (read-only on Claims).')
param claimsPrincipalId string

@description('Principal ID of mi-func-benefits (read-only on Members and Plans).')
param benefitsPrincipalId string

@description('Principal ID of mi-func-appeals (read-only on Claims; append-only on Appeals).')
param appealsPrincipalId string

@description('Optional operator Entra object ID granted Built-in Data Contributor for seeding.')
param deployerPrincipalId string = ''

var accountName = 'cosmos-azpayer-${suffix}'
var builtInDataContributorId = '00000000-0000-0000-0000-000000000002'

resource cosmosAccount 'Microsoft.DocumentDB/databaseAccounts@2024-11-15' = {
  name: accountName
  location: location
  tags: tags
  kind: 'GlobalDocumentDB'
  properties: {
    databaseAccountOfferType: 'Standard'
    consistencyPolicy: {
      defaultConsistencyLevel: 'Session'
    }
    capabilities: [
      {
        name: 'EnableServerless'
      }
    ]
    disableLocalAuth: true
    disableKeyBasedMetadataWriteAccess: true
    minimalTlsVersion: 'Tls12'
    publicNetworkAccess: 'Enabled'
    locations: [
      {
        locationName: location
        failoverPriority: 0
        isZoneRedundant: false
      }
    ]
  }
}

resource sqlDatabase 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases@2024-11-15' = {
  parent: cosmosAccount
  name: databaseName
  properties: {
    resource: {
      id: databaseName
    }
  }
}

resource membersContainer 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-11-15' = {
  parent: sqlDatabase
  name: 'Members'
  properties: {
    resource: {
      id: 'Members'
      partitionKey: {
        paths: ['/memberId']
        kind: 'Hash'
      }
    }
  }
}

resource plansContainer 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-11-15' = {
  parent: sqlDatabase
  name: 'Plans'
  properties: {
    resource: {
      id: 'Plans'
      partitionKey: {
        paths: ['/planId']
        kind: 'Hash'
      }
    }
  }
}

resource claimsContainer 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-11-15' = {
  parent: sqlDatabase
  name: 'Claims'
  properties: {
    resource: {
      id: 'Claims'
      partitionKey: {
        paths: ['/memberId']
        kind: 'Hash'
      }
    }
  }
}

resource appealsContainer 'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers@2024-11-15' = {
  parent: sqlDatabase
  name: 'Appeals'
  properties: {
    resource: {
      id: 'Appeals'
      partitionKey: {
        paths: ['/memberId']
        kind: 'Hash'
      }
    }
  }
}

// Custom Cosmos SQL Role: read-only + query on a single container (SSC-08).
resource roleContainerReader 'Microsoft.DocumentDB/databaseAccounts/sqlRoleDefinitions@2024-11-15' = {
  parent: cosmosAccount
  name: guid(cosmosAccount.id, 'neptune-container-reader')
  properties: {
    roleName: 'Neptune Container Reader'
    type: 'CustomRole'
    assignableScopes: [
      cosmosAccount.id
    ]
    permissions: [
      {
        dataActions: [
          'Microsoft.DocumentDB/databaseAccounts/readMetadata'
          'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read'
          'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/executeQuery'
        ]
      }
    ]
  }
}

// Custom Cosmos SQL Role: append-only on Appeals (no replace, upsert, or delete).
resource roleAppealsAppendOnly 'Microsoft.DocumentDB/databaseAccounts/sqlRoleDefinitions@2024-11-15' = {
  parent: cosmosAccount
  name: guid(cosmosAccount.id, 'neptune-appeals-append-only')
  properties: {
    roleName: 'Neptune Appeals Append Only'
    type: 'CustomRole'
    assignableScopes: [
      cosmosAccount.id
    ]
    permissions: [
      {
        dataActions: [
          'Microsoft.DocumentDB/databaseAccounts/readMetadata'
          'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read'
          'Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/create'
        ]
      }
    ]
  }
}

// Per-container SQL RBAC assignments (strict least privilege per Function App).
resource claimsReadAssignment 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-11-15' = {
  parent: cosmosAccount
  name: guid(cosmosAccount.id, claimsPrincipalId, 'Claims', 'reader')
  properties: {
    roleDefinitionId: roleContainerReader.id
    principalId: claimsPrincipalId
    scope: '${cosmosAccount.id}/dbs/${databaseName}/colls/Claims'
  }
  dependsOn: [claimsContainer]
}

resource benefitsMembersAssignment 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-11-15' = {
  parent: cosmosAccount
  name: guid(cosmosAccount.id, benefitsPrincipalId, 'Members', 'reader')
  properties: {
    roleDefinitionId: roleContainerReader.id
    principalId: benefitsPrincipalId
    scope: '${cosmosAccount.id}/dbs/${databaseName}/colls/Members'
  }
  dependsOn: [membersContainer]
}

resource benefitsPlansAssignment 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-11-15' = {
  parent: cosmosAccount
  name: guid(cosmosAccount.id, benefitsPrincipalId, 'Plans', 'reader')
  properties: {
    roleDefinitionId: roleContainerReader.id
    principalId: benefitsPrincipalId
    scope: '${cosmosAccount.id}/dbs/${databaseName}/colls/Plans'
  }
  dependsOn: [plansContainer]
}

resource appealsClaimsReadAssignment 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-11-15' = {
  parent: cosmosAccount
  name: guid(cosmosAccount.id, appealsPrincipalId, 'Claims', 'reader')
  properties: {
    roleDefinitionId: roleContainerReader.id
    principalId: appealsPrincipalId
    scope: '${cosmosAccount.id}/dbs/${databaseName}/colls/Claims'
  }
  dependsOn: [claimsContainer]
}

resource appealsWriteAssignment 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-11-15' = {
  parent: cosmosAccount
  name: guid(cosmosAccount.id, appealsPrincipalId, 'Appeals', 'append-only')
  properties: {
    roleDefinitionId: roleAppealsAppendOnly.id
    principalId: appealsPrincipalId
    scope: '${cosmosAccount.id}/dbs/${databaseName}/colls/Appeals'
  }
  dependsOn: [appealsContainer]
}

// Optional operator assignment so scripts/seed_cosmos.py works with disableLocalAuth: true.
resource deployerSeedAssignment 'Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments@2024-11-15' = if (!empty(deployerPrincipalId)) {
  parent: cosmosAccount
  name: guid(cosmosAccount.id, deployerPrincipalId, 'seed-contributor')
  properties: {
    roleDefinitionId: '${cosmosAccount.id}/sqlRoleDefinitions/${builtInDataContributorId}'
    principalId: deployerPrincipalId
    scope: '${cosmosAccount.id}/dbs/${databaseName}'
  }
  dependsOn: [sqlDatabase]
}

output cosmosAccountName string = cosmosAccount.name
output cosmosEndpoint string = cosmosAccount.properties.documentEndpoint
output databaseName string = sqlDatabase.name
