using System;
using System.Text.Json;

namespace Vigilant.Shared;

public record ThreatTelemetry(
    string ThreatType,
    Dictionary<string, string> Metadata,
    string? DeviceId = null,
    bool HasScreenshot = false,
    string? ScreenshotBlobName = null,
    string? UploadSasUrl = null
)
{
    // Auto-initialized fields for database indexing and event tracking
    public string id { get; init; } = Guid.NewGuid().ToString();
    public DateTime IngestedAtUtc { get; init; } = DateTime.UtcNow;
}