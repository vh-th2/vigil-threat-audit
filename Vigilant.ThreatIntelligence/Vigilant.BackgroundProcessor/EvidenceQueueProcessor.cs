// Vigilant.BackgroundProcessor/EvidenceQueueProcessor.cs
using System.Net;
using System.Text.Json;
using Azure;
using Azure.AI.DocumentIntelligence;
using Azure.Storage.Blobs;
using Microsoft.Azure.Cosmos;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;
using Vigilant.BackgroundProcessor.Services;
using Vigilant.Shared.Models;

namespace Vigilant.BackgroundProcessor;

public sealed class EvidenceQueueProcessor(
    BlobServiceClient blobServiceClient,
    DocumentIntelligenceClient ocrClient,
    CosmosClient cosmosClient,
    ILogger<EvidenceQueueProcessor> logger)
{
    [Function(nameof(ProcessEvidenceEvent))]
    public async Task ProcessEvidenceEvent(
        [QueueTrigger("evidence-queue", Connection = "AzureStorageConnection")] string queueMessage,
        CancellationToken cancellationToken)
    {
        using var doc = JsonDocument.Parse(queueMessage);
        if (!doc.RootElement.TryGetProperty("data", out var dataElem) ||
            !dataElem.TryGetProperty("url", out var urlElem))
        {
            logger.LogWarning("Skipping non-blob Event Grid payload.");
            return;
        }

        string? blobUrl = urlElem.GetString();
        if (string.IsNullOrWhiteSpace(blobUrl)) return;

        // Expected blob path: /scam-screenshots/{tenantId}/{submissionId}.jpg
        var uri = new Uri(blobUrl);
        string relativePath = uri.AbsolutePath.TrimStart('/');
        if (relativePath.StartsWith("scam-screenshots/", StringComparison.OrdinalIgnoreCase))
        {
            relativePath = relativePath["scam-screenshots/".Length..];
        }

        string[] segments = relativePath.Split('/', 2, StringSplitOptions.RemoveEmptyEntries);
        string tenantId = segments.Length == 2 ? segments[0] : "edu-research-za";
        string fileName = segments.Length == 2 ? segments[1] : segments[0];

        string baseName = Path.GetFileNameWithoutExtension(fileName);
        string submissionId = baseName.Contains('-') ? baseName.Split('-')[^1] : baseName;

        var container = cosmosClient.GetContainer("VigilantThreatDb", "ProcessedThreats");

        // FinOps Guardrail: 1.0 RU stream check prevents duplicate F0 OCR consumption on queue retry
        using ResponseMessage existing = await container.ReadItemStreamAsync(
            submissionId,
            new PartitionKey(tenantId),
            cancellationToken: cancellationToken);

        if (existing.StatusCode == HttpStatusCode.OK)
        {
            logger.LogInformation("Submission {SubmissionId} already processed; skipping OCR.", submissionId);
            return;
        }

        // 1. Download screenshot bytes from Blob Storage
        var blobClient = blobServiceClient
            .GetBlobContainerClient("scam-screenshots")
            .GetBlobClient(relativePath);

        using var memoryStream = new MemoryStream();
        await blobClient.DownloadToAsync(memoryStream, cancellationToken);
        BinaryData imageBytes = BinaryData.FromBytes(memoryStream.ToArray());

        // 2. Run Azure AI Document Intelligence F0 prebuilt-read (500 free pages/mo)
        var analyzeOptions = new AnalyzeDocumentOptions("prebuilt-read", imageBytes);
        Operation<AnalyzeResult> operation = await ocrClient.AnalyzeDocumentAsync(
            WaitUntil.Completed, analyzeOptions, cancellationToken);
        string extractedText = operation.Value.Content ?? string.Empty;

        // 3. Classify Cialdini manipulation tactics, rogue app lures & malicious URLs ($0.00 CPU)
        ScamAnalysisResult analysis = ScamAnalysisEngine.Analyze(extractedText);

        // 4. Upsert correlated threat document to Serverless Cosmos DB (/tenantId)
        var document = new ProcessedThreatDocument(
            Id: submissionId,
            TenantId: tenantId,
            OcrText: extractedText,
            Analysis: analysis,
            ProcessedAt: DateTimeOffset.UtcNow);

        await container.UpsertItemAsync(document, new PartitionKey(tenantId), cancellationToken: cancellationToken);

        logger.LogInformation(
            "Analyzed {SubmissionId} [Tenant: {TenantId}] -> Verdict: {Verdict} (Score: {Score})",
            submissionId, tenantId, analysis.Verdict, analysis.RiskScore);
    }
}