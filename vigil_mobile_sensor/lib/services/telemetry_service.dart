import 'dart:io';
import 'package:http/http.dart' as http;
import 'package:flutter/foundation.dart';

class TelemetryService {
  // Bypassing TLS to route securely over the local ADB reverse tunnel
  static const String _gatewayUrl = 'http://127.0.0.1:5025/api/telemetry/evidence';

  static Future<void> uploadEvidence(File imageFile) async {
    try {
      var uri = Uri.parse(_gatewayUrl);
      var request = http.MultipartRequest('POST', uri);
      
      request.files.add(await http.MultipartFile.fromPath('file', imageFile.path));
      var response = await request.send();

      if (response.statusCode == 202) {
        debugPrint("Handoff successful: Telemetry queued for southafricanorth.");
      } else {
        debugPrint("Edge Gateway rejected payload. Status: ${response.statusCode}");
      }
    } catch (e) {
      debugPrint("Edge network failure: $e");
    }
  }
}