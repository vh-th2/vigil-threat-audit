using System;
using System.Collections.Generic;

namespace Vigilant.BackgroundProcessor
{
    public sealed record ThreatTelemetryRecord(
        string Id,
        string TenantId,
        string BlobName,
        List<string> ExtractedUrls,
        List<string> ExtractedEmails,
        List<string> ExtractedPhoneNumbers,
        List<string> PsychologicalLures,
        string ScamCategory,
        int RiskScore,
        string RawOcrText,
        DateTime IngestedAtUtc
    );
}