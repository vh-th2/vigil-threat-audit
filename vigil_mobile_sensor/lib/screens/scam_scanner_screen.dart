// lib/screens/scam_scanner_screen.dart
import 'package:flutter/material.dart';
import 'package:image_picker/image_picker.dart';
import '../services/scam_analysis_service.dart';

class ScamScannerScreen extends StatefulWidget {
  const ScamScannerScreen({super.key});

  @override
  State<ScamScannerScreen> createState() => _ScamScannerScreenState();
}

class _ScamScannerScreenState extends State<ScamScannerScreen> {
  final ScamAnalysisService _service = ScamAnalysisService();
  final ImagePicker _picker = ImagePicker();

  bool _isAnalyzing = false;
  String? _statusMessage;
  ProcessedThreatVerdict? _verdict;
  String? _error;

  Future<void> _pickAndAnalyzeScreenshot() async {
    final XFile? picked = await _picker.pickImage(
      source: ImageSource.gallery,
      imageQuality: 85, // Compresses screenshot <250KB to speed up upload & preserve Blob free quota
      maxWidth: 1280,
    );
    if (picked == null) return;

    setState(() {
      _isAnalyzing = true;
      _error = null;
      _verdict = null;
      _statusMessage = 'Uploading encrypted telemetry via Valet Key SAS...';
    });

    try {
      final bytes = await picked.readAsBytes();
      setState(() => _statusMessage = 'Running OCR & Sociotechnical Lure Analysis...');

      final result = await _service.analyzeScreenshot(jpegBytes: bytes);
      setState(() => _verdict = result);
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      setState(() {
        _isAnalyzing = false;
        _statusMessage = null;
      });
    }
  }

  Color _verdictColor(String verdict) => switch (verdict) {
        'HighRiskScam' => const Color(0xFFD32F2F),
        'Suspicious' => const Color(0xFFF57C00),
        _ => const Color(0xFF388E3C),
      };

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Vigil Mobile Threat Audit'),
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          FilledButton.icon(
            onPressed: _isAnalyzing ? null : _pickAndAnalyzeScreenshot,
            icon: const Icon(Icons.document_scanner_outlined),
            label: Text(_isAnalyzing ? 'Analyzing Screenshot...' : 'Scan SMS / App Screenshot'),
          ),
          if (_isAnalyzing && _statusMessage != null) ...[
            const SizedBox(height: 20),
            const LinearProgressIndicator(),
            const SizedBox(height: 8),
            Text(_statusMessage!, textAlign: TextAlign.center),
          ],
          if (_error != null) ...[
            const SizedBox(height: 16),
            Card(
              color: Colors.red.shade50,
              child: Padding(
                padding: const EdgeInsets.all(12),
                child: Text('Scan Error: $_error', style: TextStyle(color: Colors.red.shade900)),
              ),
            ),
          ],
          if (_verdict != null) ...[
            const SizedBox(height: 20),
            _buildCognitiveFrictionCard(_verdict!),
          ],
        ],
      ),
    );
  }

  Widget _buildCognitiveFrictionCard(ProcessedThreatVerdict v) {
    final bannerColor = _verdictColor(v.verdict);
    return Card(
      elevation: 3,
      clipBehavior: Clip.antiAlias,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Container(
            padding: const EdgeInsets.all(16),
            color: bannerColor,
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Expanded(
                  child: Text(
                    '${v.verdict.toUpperCase()} • ${v.threatCategory}',
                    style: const TextStyle(color: Colors.white, fontWeight: FontWeight.bold, fontSize: 16),
                  ),
                ),
                Chip(
                  label: Text('Risk: ${v.riskScore}/100', style: const TextStyle(fontWeight: FontWeight.bold)),
                ),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Cognitive Friction Intervention', style: Theme.of(context).textTheme.titleMedium),
                const SizedBox(height: 6),
                Text(v.userGuidance, style: const TextStyle(fontWeight: FontWeight.w600)),
                const Divider(height: 24),
                const Text('Psychological Manipulation Tactics Detected:', style: TextStyle(fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: v.psychologicalTactics
                      .map((t) => Chip(
                            avatar: const Icon(Icons.psychology_alt, size: 18),
                            label: Text(t),
                          ))
                      .toList(),
                ),
                if (v.extractedUrls.isNotEmpty) ...[
                  const SizedBox(height: 16),
                  const Text('Defanged Indicators (Do Not Visit):', style: TextStyle(fontWeight: FontWeight.bold)),
                  const SizedBox(height: 6),
                  ...v.extractedUrls.map(
                    (url) => SelectableText(
                      url.replaceAll('http', 'hxxp'),
                      style: const TextStyle(fontFamily: 'monospace', color: Colors.redAccent),
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}