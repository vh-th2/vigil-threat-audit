import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:image_picker/image_picker.dart';
import 'package:http/http.dart' as http;
import 'screens/threat_feed_screen.dart';
import 'services/threat_feed_service.dart';

void main() => runApp(const VigilApp());

class VigilApp extends StatelessWidget {
  const VigilApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Vigil Sensor',
      theme: ThemeData(primarySwatch: Colors.blueGrey),
      home: const SensorDashboard(),
    );
  }
}

class SensorDashboard extends StatefulWidget {
  const SensorDashboard({super.key});

  @override
  State<SensorDashboard> createState() => _SensorDashboardState();
}

class _SensorDashboardState extends State<SensorDashboard> {
  // Keep 127.0.0.1:5025 while using `adb reverse tcp:5025 tcp:5025` over USB
  static const String _gatewayBaseUrl = 'https://api-vigilant-edge-san.azurewebsites.net';

  final ThreatFeedService _feedService = ThreatFeedService(baseUrl: _gatewayBaseUrl);
  File? _selectedImage;
  bool _isUploading = false;

  Future<void> _pickScreenshot() async {
    final picker = ImagePicker();
    final pickedFile = await picker.pickImage(
      source: ImageSource.gallery,
      imageQuality: 70, // Client-side compression reduces Blob Storage & bandwidth costs
    );

    if (!mounted) return;
    if (pickedFile != null) {
      setState(() {
        _selectedImage = File(pickedFile.path);
      });
    }
  }

  Future<void> _submitScamData() async {
    if (_selectedImage == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Please select a screenshot to capture scam evidence.')),
      );
      return;
    }

    setState(() => _isUploading = true);

    try {
      // 1. Request short-lived Valet Key SAS token from Vigilant.IngestionApi
      final gatewayUrl = Uri.parse('$_gatewayBaseUrl/api/telemetry');

      final telemetryPayload = {
        'threatType': 'ScreenshotEvidence',
        'deviceId': 'physical-android-edge',
        'metadata': {
          'description': 'Scam interface posing as Banking notification',
          'submittedAt': DateTime.now().toIso8601String(),
        },
        'hasScreenshot': true,
      };

      final metadataResponse = await http.post(
        gatewayUrl,
        headers: {
          'Content-Type': 'application/json',
          'X-Device-Id': 'physical-android-edge',
        },
        body: jsonEncode(telemetryPayload),
      );

      if (metadataResponse.statusCode != 202) {
        throw Exception('Gateway reject: ${metadataResponse.body}');
      }

      final responseData = jsonDecode(metadataResponse.body);
      final String? sasUploadUrl = responseData['uploadSasUrl'];

      if (sasUploadUrl == null) {
        throw Exception('Failed to generate upload tunnel permission.');
      }

      // 2. Stream binary screenshot directly to Azure Blob Storage (zero API RAM buffering)
      final fileBytes = await _selectedImage!.readAsBytes();
      final storageResponse = await http.put(
        Uri.parse(sasUploadUrl),
        headers: {
          'x-ms-blob-type': 'BlockBlob',
          'Content-Type': 'image/jpeg',
        },
        body: fileBytes,
      );

      if (storageResponse.statusCode == 201) {
        // FIX for Ln 100: Guard BuildContext after async gap
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('Scam data and screenshot successfully enqueued!'),
            backgroundColor: Colors.teal,
          ),
        );
        setState(() => _selectedImage = null);
      } else {
        throw Exception('Blob upload failed: ${storageResponse.statusCode}');
      }
    } catch (e) {
      // FIX for Ln 108: Guard BuildContext after async exception gap
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text('Failed submission: $e'),
          backgroundColor: Colors.red,
        ),
      );
    } finally {
      if (mounted) {
        setState(() => _isUploading = false);
      }
    }
  }

  void _openThreatFeed() {
    Navigator.of(context).push(
      MaterialPageRoute(
        builder: (_) => ThreatFeedScreen(feedService: _feedService),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Vigil Threat Sensor'),
        actions: [
          IconButton(
            icon: const Icon(Icons.radar),
            tooltip: 'Live Threat Feed',
            onPressed: _openThreatFeed,
          ),
        ],
      ),
      body: SingleChildScrollView(
        child: Padding(
          padding: const EdgeInsets.all(24.0),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              if (_selectedImage != null)
                Container(
                  height: 300,
                  width: double.infinity,
                  decoration: BoxDecoration(
                    borderRadius: BorderRadius.circular(12),
                    image: DecorationImage(image: FileImage(_selectedImage!), fit: BoxFit.cover),
                  ),
                )
              else
                Container(
                  height: 300,
                  width: double.infinity,
                  decoration: BoxDecoration(
                    color: Colors.grey[200],
                    borderRadius: BorderRadius.circular(12),
                    border: Border.all(color: Colors.grey[400]!),
                  ),
                  child: const Icon(Icons.image_search, size: 72, color: Colors.grey),
                ),
              const SizedBox(height: 16),
              ElevatedButton.icon(
                onPressed: _pickScreenshot,
                icon: const Icon(Icons.add_photo_alternate),
                label: const Text('Capture SMS Screenshot'),
              ),
              const SizedBox(height: 16),
              if (_isUploading)
                const CircularProgressIndicator()
              else
                ElevatedButton(
                  onPressed: _selectedImage == null ? null : _submitScamData,
                  style: ElevatedButton.styleFrom(
                    backgroundColor: Colors.redAccent,
                    minimumSize: const Size.fromHeight(48),
                  ),
                  child: const Text('Upload Evidence', style: TextStyle(color: Colors.white, fontSize: 16)),
                ),
            ],
          ),
        ),
      ),
    );
  }
}