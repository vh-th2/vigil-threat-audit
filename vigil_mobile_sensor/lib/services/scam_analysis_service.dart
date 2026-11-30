import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';
import 'package:http/http.dart' as http;

class ScamAnalysisResult {
  final String verdict;
  final int riskScore;
  final String threatCategory;
  final List<String> psychologicalTactics;
  final List<String> extractedUrls;
  final List<String> extractedIndicators;
  final String userGuidance;

  const ScamAnalysisResult({
    required this.verdict,
    required this.riskScore,
    required this.threatCategory,
    required this.psychologicalTactics,
    required this.extractedUrls,
    required this.extractedIndicators,
    required this.userGuidance,
  });

  factory ScamAnalysisResult.fromJson(Map<String, dynamic> json) {
    return ScamAnalysisResult(
      verdict: json['verdict'] as String? ?? 'Unknown',
      riskScore: (json['riskScore'] as num?)?.toInt() ?? 0,
      threatCategory: json['threatCategory'] as String? ?? 'Unclassified',
      psychologicalTactics: List<String>.from(json['psychologicalTactics'] ?? const []),
      extractedUrls: List<String>.from(json['extractedUrls'] ?? const []),
      extractedIndicators: List<String>.from(json['extractedIndicators'] ?? const []),
      userGuidance: json['userGuidance'] as String? ?? '',
    );
  }
}

class ProcessedThreatReport {
  final String id;
  final String tenantId;
  final String ocrText;
  final ScamAnalysisResult analysis;
  final DateTime processedAt;

  const ProcessedThreatReport({
    required this.id,
    required this.tenantId,
    required this.ocrText,
    required this.analysis,
    required this.processedAt,
  });

  factory ProcessedThreatReport.fromJson(Map<String, dynamic> json) {
    return ProcessedThreatReport(
      id: json['id'] as String,
      tenantId: json['tenantId'] as String? ?? 'edu-research-za',
      ocrText: json['ocrText'] as String? ?? '',
      analysis: ScamAnalysisResult.fromJson(json['analysis'] as Map<String, dynamic>),
      processedAt: DateTime.tryParse(json['processedAt'] as String? ?? '') ?? DateTime.now().toUtc(),
    );
  }
}

class ScamAnalysisService {
  ScamAnalysisService({http.Client? client}) : _client = client ?? http.Client();

  final http.Client _client;
  static const String _gatewayUrl = 'https://api-vigilant-edge-san.azurewebsites.net';
  static const String _tenantId = 'edu-research-za'; // Cosmos DB /tenantId partition key

  /// 1. Mints Valet Key SAS URI, uploads JPEG bytes to Blob, and polls for AI verdict.
  Future<ProcessedThreatReport> submitAndAnalyzeScreenshot({
    required Uint8List imageBytes,
    required String deviceId,
    void Function(String status)? onStageChanged,
  }) async {
    onStageChanged?.call('Requesting secure upload ticket...');

    final ticketResponse = await _client
        .post(
          Uri.parse('$_gatewayUrl/api/telemetry'),
          headers: const {
            'Content-Type': 'application/json',
            'X-Tenant-Id': _tenantId,
          },
          body: jsonEncode({
            'deviceId': deviceId,
            'contentType': 'image/jpeg',
            'capturedAt': DateTime.now().toUtc().toIso8601String(),
          }),
        )
        .timeout(const Duration(seconds: 25)); // Absorbs ~5s F1 Linux cold start

    if (ticketResponse.statusCode != 200 && ticketResponse.statusCode != 202) {
      throw Exception('Gateway rejected ticket request: HTTP ${ticketResponse.statusCode}');
    }

    final ticketJson = jsonDecode(ticketResponse.body) as Map<String, dynamic>;
    final String submissionId = ticketJson['submissionId'] as String;
    final String uploadUrl = ticketJson['uploadUrl'] as String;

    onStageChanged?.call('Uploading encrypted screenshot...');
    final blobResponse = await _client
        .put(
          Uri.parse(uploadUrl),
          headers: const {
            'x-ms-blob-type': 'BlockBlob',
            'Content-Type': 'image/jpeg',
          },
          body: imageBytes,
        )
        .timeout(const Duration(seconds: 20));

    if (blobResponse.statusCode != 201) {
      throw Exception('Blob upload failed: HTTP ${blobResponse.statusCode}');
    }

    return _pollForVerdict(submissionId, onStageChanged: onStageChanged);
  }

  /// 2. Polls GET /api/threats/{submissionId} (1 RU point-read) until OCR + AI scoring finishes.
  Future<ProcessedThreatReport> _pollForVerdict(
    String submissionId, {
    void Function(String status)? onStageChanged,
    int maxAttempts = 8,
    Duration interval = const Duration(seconds: 3),
  }) async {
    final uri = Uri.parse('$_gatewayUrl/api/threats/$submissionId');

    for (int attempt = 1; attempt <= maxAttempts; attempt++) {
      onStageChanged?.call('Running AI OCR & psychological analysis ($attempt/$maxAttempts)...');
      await Future.delayed(interval);

      final response = await _client.get(
        uri,
        headers: const {
          'Accept': 'application/json',
          'X-Tenant-Id': _tenantId,
        },
      ).timeout(const Duration(seconds: 15));

      if (response.statusCode == 200) {
        final decoded = jsonDecode(response.body) as Map<String, dynamic>;
        return ProcessedThreatReport.fromJson(decoded);
      }
      if (response.statusCode != 202) {
        throw Exception('Unexpected analysis status: HTTP ${response.statusCode}');
      }
    }

    throw TimeoutException('AI analysis is still queued. Check the Threat Radar feed in 30 seconds.');
  }
}