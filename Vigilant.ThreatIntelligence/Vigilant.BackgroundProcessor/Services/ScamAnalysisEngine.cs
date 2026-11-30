// Vigilant.BackgroundProcessor/Services/ScamAnalysisEngine.cs
using System.Text.RegularExpressions;
using Vigilant.Shared.Models;

namespace Vigilant.BackgroundProcessor.Services;

public static class ScamAnalysisEngine
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    // O(n) NonBacktracking prevents crafted scam text from spiking Azure Functions GB-s billing
    private static readonly Regex UrlPattern = new(
        @"https?://[^\s""'<>]+",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        RegexTimeout);

    private static readonly Regex ApkFilePattern = new(
        @"\b[a-z0-9._-]+\.apk\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
        RegexTimeout);

    private static readonly string[] AuthorityKeywords =
    [
        "sars", "efiling", "rica", "fnb", "capitec", "standard bank",
        "absa", "nedbank", "tyme", "vodacom", "mtn", "telkom", "saps", "sapo", "sassa"
    ];

    private static readonly string[] UrgencyFearKeywords =
    [
        "urgent", "suspended", "within 24 hours", "blocked", "immediately",
        "final notice", "on hold", "unusual activity", "sim swap", "deactivated", "expire"
    ];

    private static readonly string[] RewardBaitKeywords =
    [
        "refund", "payout", "won", "grant", "r350", "claim now",
        "cashback", "voucher", "pre-approved", "unclaimed"
    ];

    private static readonly string[] RogueAppKeywords =
    [
        "install update", "unknown sources", "accessibility service", "enable accessibility",
        "whatsapp gold", "whatsapp pink", "security plugin", "banking update", "sideload"
    ];

    private static readonly string[] HighRiskUrlTokens =
    [
        ".icu", ".top", ".xyz", ".sbs", ".cfd", ".buzz", ".vip",
        "bit.ly", "tinyurl.com", "is.gd", "cutt.ly", "-verify", "-za."
    ];

    public static ScamAnalysisResult Analyze(string rawText)
    {
        if (string.IsNullOrWhiteSpace(rawText))
        {
            return new ScamAnalysisResult(
                Verdict: "Safe",
                RiskScore: 0,
                ThreatCategory: "None",
                PsychologicalTactics: [],
                ExtractedUrls: [],
                ExtractedIndicators: [],
                UserGuidance: "No readable text detected in screenshot.");
        }

        string normalized = rawText.ToLowerInvariant();
        var tactics = new List<string>();
        var indicators = new List<string>();
        int score = 0;

        // 1. Malicious URL Extraction & TLD / Shortener Heuristics
        List<string> urls = UrlPattern
            .Matches(rawText)
            .Select(m => m.Value.TrimEnd('.', ',', ')', ';', ']'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (urls.Count > 0)
        {
            score += 25;
            indicators.Add($"URLCount:{urls.Count}");

            if (urls.Any(u => HighRiskUrlTokens.Any(t => u.Contains(t, StringComparison.OrdinalIgnoreCase))))
            {
                score += 30;
                indicators.Add("Indicator:HighRisk_TLD_Or_Shortener");
            }
        }

        // 2. Rogue App / Sideloaded Android APK Malware Detection
        bool hasApkArtifact = ApkFilePattern.IsMatch(rawText) ||
                              urls.Any(u => u.EndsWith(".apk", StringComparison.OrdinalIgnoreCase));
        bool isRogueApp = hasApkArtifact || RogueAppKeywords.Any(normalized.Contains);

        if (isRogueApp)
        {
            score += 45;
            tactics.Add("TechnicalDeception_RogueApp");
            indicators.Add("Vector:Sideloaded_APK_Or_Permission_Abuse");
        }

        // 3. Cialdini Sociotechnical Manipulation Vectors (Research Codebook Alignment)
        if (AuthorityKeywords.Any(normalized.Contains))
        {
            score += 25;
            tactics.Add("AuthorityImpersonation");
            indicators.Add("Entity:Trusted_Institution_Spoofing");
        }

        if (UrgencyFearKeywords.Any(normalized.Contains))
        {
            score += 25;
            tactics.Add("ManufacturedUrgency_Fear");
            indicators.Add("Trigger:Account_Or_SIM_Suspension_Threat");
        }

        if (RewardBaitKeywords.Any(normalized.Contains))
        {
            score += 20;
            tactics.Add("Scarcity_RewardBait");
            indicators.Add("Trigger:Financial_Payout_Incentive");
        }

        int clampedScore = Math.Clamp(score, 0, 100);
        string verdict = clampedScore switch
        {
            >= 70 => "HighRiskScam",
            >= 35 => "Suspicious",
            _ => "Safe"
        };

        string category = isRogueApp
            ? "Rogue_Apk_Malware"
            : urls.Count > 0 && tactics.Count > 0
                ? "Smishing_Credential_Harvest"
                : urls.Count > 0
                    ? "Malicious_Phishing_Url"
                    : tactics.Count > 0
                        ? "Social_Engineering_Lure"
                        : "Benign_Message";

        string guidance = verdict switch
        {
            "HighRiskScam" when isRogueApp =>
                "CRITICAL: Never install .APK files from SMS/chat links or grant Accessibility permissions. Delete immediately.",
            "HighRiskScam" =>
                "STOP: High-confidence mobile scam detected. Do NOT tap links or share OTPs. Verify via your provider's official app.",
            "Suspicious" =>
                "CAUTION: Persuasion triggers or external links detected. Verify sender identity via an official channel.",
            _ => "No known SMS phishing, rogue APK, or coercive manipulation vectors detected."
        };

        return new ScamAnalysisResult(
            Verdict: verdict,
            RiskScore: clampedScore,
            ThreatCategory: category,
            PsychologicalTactics: tactics,
            ExtractedUrls: urls,
            ExtractedIndicators: indicators,
            UserGuidance: guidance);
    }
}