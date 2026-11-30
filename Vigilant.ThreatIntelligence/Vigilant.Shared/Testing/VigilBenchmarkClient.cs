// Vigilant.Shared/Testing/VigilBenchmarkClient.cs
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Vigilant.Shared.Models;

namespace Vigilant.Shared.Testing;

public sealed record BenchmarkSample(
    string SampleId,
    string ExpectedVerdict,
    string ExpectedCategory,
    byte[] JpegBytes);

public sealed record BenchmarkRow(
    string SampleId,
    string ExpectedVerdict,
    string ActualVerdict,
    string ActualCategory,
    int RiskScore,
    double EndToEndLatencySeconds,
    bool IsCorrect);

public sealed class VigilBenchmarkClient(HttpClient http, string tenantId = "edu-research-za")
{
    public async Task<BenchmarkRow> RunSingleSampleAsync(BenchmarkSample sample, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();

        // 1. Mint 5-min write-only Valet Key SAS URI
        using var ticketReq = new HttpRequestMessage(HttpMethod.Post, "/api/telemetry")
        {
            Content = JsonContent.Create(new { deviceId = $"bench-{sample.SampleId}", contentType = "image/jpeg" })
        };
        ticketReq.Headers.Add("X-Tenant-Id", tenantId);

        using HttpResponseMessage ticketRes = await http.SendAsync(ticketReq, ct);
        ticketRes.EnsureSuccessStatusCode();

        var ticket = await ticketRes.Content.ReadFromJsonAsync<TicketDto>(cancellationToken: ct)
            ?? throw new InvalidOperationException("Empty SAS ticket response.");

        // 2. Direct-to-Blob PUT (bypasses F1 App Service CPU & bandwidth)
        using var blobPut = new HttpRequestMessage(HttpMethod.Put, ticket.UploadUrl)
        {
            Content = new ByteArrayContent(sample.JpegBytes)
        };
        blobPut.Content.Headers.ContentType = new MediaTypeHeaderValue("image/jpeg");
        blobPut.Headers.Add("x-ms-blob-type", "BlockBlob");

        using (HttpResponseMessage putRes = await http.SendAsync(blobPut, ct))
        {
            putRes.EnsureSuccessStatusCode();
        }

        // 3. Poll 1.0 RU Cosmos DB Serverless point-read endpoint
        for (int poll = 1; poll <= 15; poll++)
        {
            await Task.Delay(TimeSpan.FromSeconds(3), ct);
            using var pollReq = new HttpRequestMessage(HttpMethod.Get, $"/api/threats/{ticket.SubmissionId}");
            pollReq.Headers.Add("X-Tenant-Id", tenantId);

            using HttpResponseMessage pollRes = await http.SendAsync(pollReq, ct);
            if (pollRes.StatusCode == HttpStatusCode.OK)
            {
                sw.Stop();
                var doc = await pollRes.Content.ReadFromJsonAsync<ProcessedThreatDocument>(cancellationToken: ct)!;
                return new BenchmarkRow(
                    SampleId: sample.SampleId,
                    ExpectedVerdict: sample.ExpectedVerdict,
                    ActualVerdict: doc.Analysis.Verdict,
                    ActualCategory: doc.Analysis.ThreatCategory,
                    RiskScore: doc.Analysis.RiskScore,
                    EndToEndLatencySeconds: Math.Round(sw.Elapsed.TotalSeconds, 2),
                    IsCorrect: string.Equals(sample.ExpectedVerdict, doc.Analysis.Verdict, StringComparison.OrdinalIgnoreCase));
            }
        }

        throw new TimeoutException($"Sample {sample.SampleId} timed out ({ticket.SubmissionId}).");
    }

    private sealed record TicketDto(string SubmissionId, string UploadUrl);
}