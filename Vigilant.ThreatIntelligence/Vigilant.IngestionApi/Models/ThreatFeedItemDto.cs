using System;
using System.Collections.Generic;

namespace Vigilant.IngestionApi.Models
{
    public sealed record ThreatFeedItemDto(
        string Id,
        string ScamCategory,
        int RiskScore,
        List<string> ExtractedUrls,
        List<string> ExtractedEmails,
        List<string> ExtractedPhoneNumbers,
        List<string> PsychologicalLures,
        DateTime IngestedAtUtc
    );
}