import 'package:flutter/material.dart';
import '../services/scam_analysis_service.dart';

class AiVerdictCard extends StatelessWidget {
  const AiVerdictCard({super.key, required this.report});

  final ProcessedThreatReport report;

  Color _verdictColor(int score) {
    if (score >= 70) return const Color(0xFFD32F2F); // High-Risk Scam Red
    if (score >= 40) return const Color(0xFFF57C00); // Suspicious Amber
    return const Color(0xFF2E7D32);                  // Low-Risk Green
  }

  IconData _verdictIcon(int score) {
    if (score >= 70) return Icons.gpp_bad_rounded;
    if (score >= 40) return Icons.warning_amber_rounded;
    return Icons.verified_user_rounded;
  }

  @override
  Widget build(BuildContext context) {
    final analysis = report.analysis;
    final accent = _verdictColor(analysis.riskScore);

    return Card(
      elevation: 3,
      margin: const EdgeInsets.symmetric(vertical: 12),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: accent.withValues(alpha: 0.45), width: 1.5),
      ),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(_verdictIcon(analysis.riskScore), color: accent, size: 30),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        analysis.verdict.toUpperCase(),
                        style: TextStyle(
                          color: accent,
                          fontWeight: FontWeight.w800,
                          fontSize: 16,
                          letterSpacing: 0.6,
                        ),
                      ),
                      Text(
                        'Category: ${analysis.threatCategory}',
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                    ],
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                  decoration: BoxDecoration(
                    color: accent.withValues(alpha: 0.12),
                    borderRadius: BorderRadius.circular(20),
                  ),
                  child: Text(
                    'Risk ${analysis.riskScore}/100',
                    style: TextStyle(color: accent, fontWeight: FontWeight.bold),
                  ),
                ),
              ],
            ),
            const Divider(height: 24),
            Text(
              'Recommended Action',
              style: Theme.of(context).textTheme.labelLarge?.copyWith(fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 4),
            Text(analysis.userGuidance, style: Theme.of(context).textTheme.bodyMedium),
            if (analysis.psychologicalTactics.isNotEmpty) ...[
              const SizedBox(height: 14),
              Text(
                'Detected Psychological Manipulation Vectors',
                style: Theme.of(context).textTheme.labelLarge?.copyWith(fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: analysis.psychologicalTactics
                    .map((tactic) => Chip(
                          label: Text(tactic, style: const TextStyle(fontSize: 12)),
                          backgroundColor: accent.withValues(alpha: 0.10),
                          side: BorderSide.none,
                          visualDensity: VisualDensity.compact,
                        ))
                    .toList(),
              ),
            ],
            if (analysis.extractedUrls.isNotEmpty) ...[
              const SizedBox(height: 14),
              Text(
                'Extracted Suspicious URLs',
                style: Theme.of(context).textTheme.labelLarge?.copyWith(fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 4),
              ...analysis.extractedUrls.map(
                (url) => Text(
                  '• $url',
                  style: TextStyle(color: accent, fontFamily: 'monospace', fontSize: 12),
                ),
              ),
            ],
            if (report.ocrText.isNotEmpty) ...[
              const SizedBox(height: 12),
              ExpansionTile(
                tilePadding: EdgeInsets.zero,
                title: const Text('View Extracted OCR Transcript', style: TextStyle(fontSize: 13)),
                children: [
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: Colors.grey.withValues(alpha: 0.1),
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: Text(report.ocrText, style: const TextStyle(fontSize: 12)),
                  ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }
}