using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading.RateLimiting;
using Azure.Storage.Blobs;
using Azure.Storage.Sas;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Azure.Cosmos;
using Vigilant.Shared.Models;

var builder = WebApplication.CreateBuilder(args);

string storageConnection = builder.Configuration["AzureStorageConnection"]
    ?? throw new InvalidOperationException("Missing AzureStorageConnection.");
string cosmosConnection = builder.Configuration["CosmosDbConnection"]
    ?? throw new InvalidOperationException("Missing CosmosDbConnection.");

builder.Services.AddSingleton(_ => new BlobServiceClient(storageConnection));
builder.Services.AddSingleton(_ => new CosmosClient(cosmosConnection, new CosmosClientOptions
{
    ConnectionMode = ConnectionMode.Gateway,
    RequestTimeout = TimeSpan.FromSeconds(15),
    UseSystemTextJsonSerializerWithOptions = new JsonSerializerOptions
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    }
}));

builder.Services.AddHttpClient();
builder.Services.AddOutputCache();

// FinOps Guardrail: Shields F1 CPU (60 min/day) & F0 OCR (500 pages/mo) from runaway client loops
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddFixedWindowLimiter("sas-mint-cap", opt =>
    {
        opt.PermitLimit = 15;
        opt.Window = TimeSpan.FromMinutes(1);
        opt.QueueLimit = 0;
    });
});

var app = builder.Build();
app.UseRateLimiter();
app.UseOutputCache();

// Initialize container ONCE on cold start (saves 1 Storage transaction per mobile scan)
await app.Services
    .GetRequiredService<BlobServiceClient>()
    .GetBlobContainerClient("scam-screenshots")
    .CreateIfNotExistsAsync();

static string ResolveTenantId(HttpContext ctx)
{
    string raw = ctx.Request.Headers["X-Tenant-Id"].FirstOrDefault() ?? "edu-research-za";
    string clean = new string(raw.Where(c => char.IsLetterOrDigit(c) || c == '-').Take(48).ToArray());
    return string.IsNullOrWhiteSpace(clean) ? "edu-research-za" : clean.ToLowerInvariant();
}

app.MapGet("/health", () => Results.Ok(new
{
    status = "Healthy",
    region = "southafricanorth",
    finOpsMode = "AlwaysFree_Serverless_Guarded"
}));

// 1. Valet Key Ingestion Ticket: Mints 5-min write-only SAS URI (0% binary bytes touch F1 RAM/CPU)
app.MapPost("/api/telemetry", (
    [FromBody(EmptyBodyBehavior = EmptyBodyBehavior.Allow)] TelemetryTicketRequest? request,
    BlobServiceClient blobServiceClient,
    HttpContext httpContext,
    ILogger<Program> logger) =>
{
    string deviceId = string.IsNullOrWhiteSpace(request?.DeviceId) ? "sm-a176b-research" : request.DeviceId;
    string tenantId = ResolveTenantId(httpContext);
    string submissionId = Guid.NewGuid().ToString("N");
    string blobPath = $"{tenantId}/{submissionId}.jpg";

    var blobClient = blobServiceClient
        .GetBlobContainerClient("scam-screenshots")
        .GetBlobClient(blobPath);

    if (!blobClient.CanGenerateSasUri)
    {
        logger.LogError("BlobClient.CanGenerateSasUri is false. Verify AccountKey in AzureStorageConnection.");
        return Results.Problem("Storage SAS signing unavailable.", statusCode: StatusCodes.Status500InternalServerError);
    }

    DateTimeOffset expiresOn = DateTimeOffset.UtcNow.AddMinutes(5);
    var sasBuilder = new BlobSasBuilder
    {
        BlobContainerName = "scam-screenshots",
        BlobName = blobPath,
        Resource = "b",
        Protocol = SasProtocol.Https,
        StartsOn = DateTimeOffset.UtcNow.AddMinutes(-1),
        ExpiresOn = expiresOn
    };
    sasBuilder.SetPermissions(BlobSasPermissions.Create | BlobSasPermissions.Write);

    string signedUri = blobClient.GenerateSasUri(sasBuilder).ToString();

    logger.LogInformation("Minted Valet Key {SubmissionId} [Tenant: {TenantId}, Device: {DeviceId}]",
        submissionId, tenantId, deviceId);

    return Results.Accepted(
        $"/api/threats/{submissionId}",
        new TelemetryTicketResponse(
            SubmissionId: submissionId,
            TenantId: tenantId,
            BlobPath: blobPath,
            UploadUrl: signedUri,
            ExpiresAtUtc: expiresOn));
}).RequireRateLimiting("sas-mint-cap");

// 2. Exact 1.0 RU Cosmos DB Serverless Point-Read (Polled by Flutter SensorDashboard)
app.MapGet("/api/threats/{submissionId}", async (
    string submissionId,
    CosmosClient cosmosClient,
    HttpContext httpContext,
    ILogger<Program> logger) =>
{
    string tenantId = ResolveTenantId(httpContext);
    var container = cosmosClient.GetContainer("VigilantThreatDb", "ProcessedThreats");

    try
    {
        ItemResponse<ProcessedThreatDocument> response =
            await container.ReadItemAsync<ProcessedThreatDocument>(
                id: submissionId,
                partitionKey: new PartitionKey(tenantId));

        logger.LogInformation("Point-read {SubmissionId} [Tenant: {TenantId}] -> {RuCharge} RUs",
            submissionId, tenantId, response.RequestCharge);

        return Results.Ok(response.Resource);
    }
    catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
    {
        return Results.Accepted(
            $"/api/threats/{submissionId}",
            new { status = "Processing", submissionId, tenantId });
    }
});

// 3. Privacy-Safe, RU-Trimmed Live Threat Radar Feed (Cached 30s per Tenant = 0 RU repeat reads)
app.MapGet("/api/threats/feed", async (
    [FromQuery] int? limit,
    [FromQuery] int? minRisk,
    CosmosClient cosmosClient,
    HttpContext httpContext) =>
{
    int clampedLimit = Math.Clamp(limit ?? 20, 1, 50);
    int riskThreshold = Math.Clamp(minRisk ?? 30, 0, 100);
    string tenantId = ResolveTenantId(httpContext);

    var container = cosmosClient.GetContainer("VigilantThreatDb", "ProcessedThreats");

    // Excludes raw c.ocrText to enforce POPIA data minimization & cut Serverless RUs ~45%
    var query = new QueryDefinition("""
        SELECT TOP @limit
            c.id,
            c.tenantId,
            c.analysis,
            c.processedAt
        FROM c
        WHERE c.tenantId = @tenantId AND c.analysis.riskScore >= @minRisk
        ORDER BY c.processedAt DESC
        """)
        .WithParameter("@limit", clampedLimit)
        .WithParameter("@tenantId", tenantId)
        .WithParameter("@minRisk", riskThreshold);

    var items = new List<ThreatFeedProjection>();
    double ruCharge = 0;

    using var iterator = container.GetItemQueryIterator<ThreatFeedProjection>(
        query,
        requestOptions: new QueryRequestOptions { PartitionKey = new PartitionKey(tenantId) });

    while (iterator.HasMoreResults)
    {
        FeedResponse<ThreatFeedProjection> page = await iterator.ReadNextAsync();
        ruCharge += page.RequestCharge;
        items.AddRange(page);
    }

    return Results.Ok(new
    {
        tenantId,
        count = items.Count,
        ruCharge = Math.Round(ruCharge, 2),
        items
    });
}).CacheOutput(policy => policy
    .Expire(TimeSpan.FromSeconds(30))
    .SetVaryByQuery("limit", "minRisk")
    .SetVaryByHeader("X-Tenant-Id"));

// 4. Empirical Dissertation & B2B Executive Telemetry Summary (Cached 60s)
app.MapGet("/api/threats/metrics", async (
    CosmosClient cosmosClient,
    HttpContext httpContext) =>
{
    string tenantId = ResolveTenantId(httpContext);
    var container = cosmosClient.GetContainer("VigilantThreatDb", "ProcessedThreats");

    var query = new QueryDefinition(
        "SELECT c.analysis.verdict, c.analysis.threatCategory, c.analysis.riskScore FROM c WHERE c.tenantId = @tenantId")
        .WithParameter("@tenantId", tenantId);

    var rows = new List<MetricRow>();
    double ruCharge = 0;

    using var iterator = container.GetItemQueryIterator<MetricRow>(
        query,
        requestOptions: new QueryRequestOptions { PartitionKey = new PartitionKey(tenantId) });

    while (iterator.HasMoreResults)
    {
        FeedResponse<MetricRow> page = await iterator.ReadNextAsync();
        ruCharge += page.RequestCharge;
        rows.AddRange(page);
    }

    return Results.Ok(new
    {
        tenantId,
        totalSamples = rows.Count,
        ruCharge = Math.Round(ruCharge, 2),
        verdictBreakdown = rows.GroupBy(r => r.Verdict).ToDictionary(g => g.Key, g => g.Count()),
        categoryBreakdown = rows.GroupBy(r => r.ThreatCategory).ToDictionary(g => g.Key, g => g.Count()),
        meanRiskScore = rows.Count > 0 ? Math.Round(rows.Average(r => r.RiskScore), 1) : 0
    });
}).CacheOutput(policy => policy.Expire(TimeSpan.FromSeconds(60)).SetVaryByHeader("X-Tenant-Id"));

// 5. Zero-Dependency $0.90 FinOps Circuit Breaker (Uses native App Service Managed Identity endpoint)
app.MapPost("/api/finops/circuit-breaker", async (
    [FromQuery] string? code,
    IConfiguration config,
    IHttpClientFactory httpClientFactory,
    ILogger<Program> logger,
    CancellationToken ct) =>
{
    string? expectedSecret = config["FinOpsWebhookSecret"];
    if (string.IsNullOrWhiteSpace(expectedSecret) || code != expectedSecret)
    {
        return Results.Unauthorized();
    }

    string? identityEndpoint = Environment.GetEnvironmentVariable("IDENTITY_ENDPOINT");
    string? identityHeader = Environment.GetEnvironmentVariable("IDENTITY_HEADER");
    if (string.IsNullOrWhiteSpace(identityEndpoint) || string.IsNullOrWhiteSpace(identityHeader))
    {
        return Results.Problem("System-Assigned Managed Identity is not enabled on this App Service.", statusCode: 500);
    }

    using HttpClient http = httpClientFactory.CreateClient();

    // Acquire ARM bearer token directly from local Azure App Service IMDS sidecar (0 NuGet dependencies)
    using var tokenReq = new HttpRequestMessage(
        HttpMethod.Get,
        $"{identityEndpoint}?resource=https://management.azure.com/&api-version=2019-08-01");
    tokenReq.Headers.Add("X-IDENTITY-HEADER", identityHeader);

    using HttpResponseMessage tokenRes = await http.SendAsync(tokenReq, ct);
    tokenRes.EnsureSuccessStatusCode();

    using JsonDocument tokenDoc = JsonDocument.Parse(await tokenRes.Content.ReadAsStringAsync(ct));
    string accessToken = tokenDoc.RootElement.GetProperty("access_token").GetString()!;

    string subId = config["TargetSubscriptionId"] ?? "37f9e44f-3723-4c8b-8028-4aeeac97e0b8";
    string rg = config["TargetResourceGroup"] ?? "rg-vigilant-prod";

    logger.LogCritical("FINOPS $0.90 CIRCUIT BREAKER TRIGGERED. Stopping compute in {ResourceGroup}.", rg);
    http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

    foreach (string site in new[] { "func-vigilant-worker-san", "api-vigilant-edge-san" })
    {
        string stopUrl = $"https://management.azure.com/subscriptions/{subId}/resourceGroups/{rg}/providers/Microsoft.Web/sites/{site}/stop?api-version=2023-12-01";
        await http.PostAsync(stopUrl, content: null, ct);
    }

    return Results.Ok(new { status = "ComputeHibernated" });
});

app.Run();

// Strict C# DTOs (System.Text.Json camelCase)
public sealed record TelemetryTicketRequest(
    string? DeviceId,
    string? ContentType,
    DateTimeOffset? CapturedAt);

public sealed record TelemetryTicketResponse(
    string SubmissionId,
    string TenantId,
    string BlobPath,
    string UploadUrl,
    DateTimeOffset ExpiresAtUtc);

public sealed record ThreatFeedProjection(
    string Id,
    string TenantId,
    ScamAnalysisResult Analysis,
    DateTimeOffset ProcessedAt);

public sealed record MetricRow(
    string Verdict,
    string ThreatCategory,
    int RiskScore);