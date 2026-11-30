import 'dart:convert';
import 'package:http/http.dart' as http;

class ThreatAlert {
  final String id;
  final String scamCategory;
  final int riskScore;
  final List<String> extractedUrls;
  final List<String> extractedEmails;
  final List<String> extractedPhoneNumbers;
  final List<String> psychologicalLures;
  final DateTime ingestedAtUtc;

  ThreatAlert({
    required this.id,
    required this.scamCategory,
    required this.riskScore,
    required this.extractedUrls,
    required this.extractedEmails,
    required this.extractedPhoneNumbers,
    required this.psychologicalLures,
    required this.ingestedAtUtc,
  });

  factory ThreatAlert.fromJson(Map<String, dynamic> json) {
    return ThreatAlert(
      id: json['id'] as String? ?? '',
      scamCategory: json['scamCategory'] as String? ?? 'Unclassified_Telemetry',
      riskScore: (json['riskScore'] as num?)?.toInt() ?? 0,
      extractedUrls: List<String>.from(json['extractedUrls'] ?? const []),
      extractedEmails: List<String>.from(json['extractedEmails'] ?? const []),
      extractedPhoneNumbers: List<String>.from(json['extractedPhoneNumbers'] ?? const []),
      psychologicalLures: List<String>.from(json['psychologicalLures'] ?? const []),
      ingestedAtUtc: DateTime.parse(json['ingestedAtUtc'] as String),
    );
  }
}

class ThreatFeedService {
  final String baseUrl;
  final http.Client _client;

  ThreatFeedService({required this.baseUrl, http.Client? client})
      : _client = client ?? http.Client();

  Future<List<ThreatAlert>> fetchLiveFeed({int limit = 20, int minRisk = 30}) async {
    final uri = Uri.parse('$baseUrl/api/threats/feed?limit=$limit&minRisk=$minRisk');
    final response = await _client.get(uri).timeout(const Duration(seconds: 20));

    if (response.statusCode != 200) {
      throw Exception('Threat feed error (${response.statusCode}): ${response.body}');
    }

    final decoded = jsonDecode(response.body) as Map<String, dynamic>;
    final items = decoded['items'] as List<dynamic>? ?? const [];
    return items
        .map((item) => ThreatAlert.fromJson(item as Map<String, dynamic>))
        .toList();
  }
}
