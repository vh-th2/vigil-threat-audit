// Vigilant.BackgroundProcessor/Program.cs
using System.Text.Json;
using Azure;
using Azure.AI.DocumentIntelligence;
using Azure.Storage.Blobs;
using Microsoft.Azure.Cosmos;
using Microsoft.Azure.Functions.Worker.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

var builder = FunctionsApplication.CreateBuilder(args);

string storageConnection = Environment.GetEnvironmentVariable("AzureStorageConnection")
    ?? Environment.GetEnvironmentVariable("AzureWebJobsStorage")
    ?? throw new InvalidOperationException("Missing AzureStorageConnection / AzureWebJobsStorage.");

string aiEndpoint = Environment.GetEnvironmentVariable("AiServiceEndpoint")
    ?? Environment.GetEnvironmentVariable("DocumentIntelligenceEndpoint")
    ?? throw new InvalidOperationException("Missing AiServiceEndpoint.");

string aiKey = Environment.GetEnvironmentVariable("AiServiceKey")
    ?? Environment.GetEnvironmentVariable("DocumentIntelligenceKey")
    ?? throw new InvalidOperationException("Missing AiServiceKey.");

string cosmosConnection = Environment.GetEnvironmentVariable("CosmosDbConnection")
    ?? throw new InvalidOperationException("Missing CosmosDbConnection.");

builder.Services.AddSingleton(_ => new BlobServiceClient(storageConnection));
builder.Services.AddSingleton(_ => new DocumentIntelligenceClient(new Uri(aiEndpoint), new AzureKeyCredential(aiKey)));

// Matches Vigilant.IngestionApi serializer 1:1 so [JsonPropertyName("id")] & positional records serialize cleanly
builder.Services.AddSingleton(_ => new CosmosClient(cosmosConnection, new CosmosClientOptions
{
    ConnectionMode = ConnectionMode.Gateway,
    RequestTimeout = TimeSpan.FromSeconds(15),
    UseSystemTextJsonSerializerWithOptions = new JsonSerializerOptions
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    }
}));

builder.Build().Run();