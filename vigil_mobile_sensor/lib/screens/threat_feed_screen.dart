import 'package:flutter/material.dart';
import '../services/threat_feed_service.dart';

class ThreatFeedScreen extends StatefulWidget {
  final ThreatFeedService feedService;

  const ThreatFeedScreen({super.key, required this.feedService});

  @override
  State<ThreatFeedScreen> createState() => _ThreatFeedScreenState();
}

class _ThreatFeedScreenState extends State<ThreatFeedScreen> {
  late Future<List<ThreatAlert>> _feedFuture;

  @override
  void initState() {
    super.initState();
    _feedFuture = widget.feedService.fetchLiveFeed(limit: 25, minRisk: 20);
  }

  Future<void> _refresh() async {
    setState(() {
      _feedFuture = widget.feedService.fetchLiveFeed(limit: 25, minRisk: 20);
    });
    await _feedFuture;
  }

  Color _severityColor(int score) {
    if (score >= 80) return Colors.red.shade700;
    if (score >= 50) return Colors.orange.shade800;
    return Colors.amber.shade800;
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Vigil Live Threat Feed'),
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh),
            onPressed: _refresh,
            tooltip: 'Refresh Telemetry',
          ),
        ],
      ),
      body: RefreshIndicator(
        onRefresh: _refresh,
        child: FutureBuilder<List<ThreatAlert>>(
          future: _feedFuture,
          builder: (context, snapshot) {
            if (snapshot.connectionState == ConnectionState.waiting) {
              return const Center(child: CircularProgressIndicator());
            }
            if (snapshot.hasError) {
              return ListView(
                padding: const EdgeInsets.all(24),
                children: [
                  Text('Failed to load threat feed:\n${snapshot.error}'),
                  const SizedBox(height: 12),
                  ElevatedButton(onPressed: _refresh, child: const Text('Retry')),
                ],
              );
            }

            final alerts = snapshot.data ?? const [];
            if (alerts.isEmpty) {
              return ListView(
                padding: const EdgeInsets.all(24),
                children: const [
                  Center(child: Text('No verified threats above risk threshold yet.')),
                ],
              );
            }

            return ListView.separated(
              padding: const EdgeInsets.all(12),
              itemCount: alerts.length,
              separatorBuilder: (_, _) => const SizedBox(height: 10),
              itemBuilder: (context, index) {
                final alert = alerts[index];
                final badgeColor = _severityColor(alert.riskScore);
                final iocs = [
                  ...alert.extractedUrls,
                  ...alert.extractedEmails,
                  ...alert.extractedPhoneNumbers,
                ];

                return Card(
                  elevation: 2,
                  child: Padding(
                    padding: const EdgeInsets.all(14),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          mainAxisAlignment: MainAxisAlignment.spaceBetween,
                          children: [
                            Expanded(
                              child: Text(
                                alert.scamCategory.replaceAll('_', ' '),
                                style: const TextStyle(
                                  fontWeight: FontWeight.bold,
                                  fontSize: 15,
                                ),
                              ),
                            ),
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                              decoration: BoxDecoration(
                                color: badgeColor.withValues(alpha: 0.15),
                                borderRadius: BorderRadius.circular(12),
                                border: Border.all(color: badgeColor),
                              ),
                              child: Text(
                                'RISK ${alert.riskScore}/100',
                                style: TextStyle(
                                  color: badgeColor,
                                  fontWeight: FontWeight.w700,
                                  fontSize: 12,
                                ),
                              ),
                            ),
                          ],
                        ),
                        if (iocs.isNotEmpty) ...[
                          const SizedBox(height: 8),
                          Text(
                            'Detected IoCs: ${iocs.join(' • ')}',
                            style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                          ),
                        ],
                        if (alert.psychologicalLures.isNotEmpty) ...[
                          const SizedBox(height: 8),
                          Wrap(
                            spacing: 6,
                            runSpacing: 4,
                            children: alert.psychologicalLures
                                .map((lure) => Chip(
                                      label: Text(lure, style: const TextStyle(fontSize: 11)),
                                      visualDensity: VisualDensity.compact,
                                    ))
                                .toList(),
                          ),
                        ],
                      ],
                    ),
                  ),
                );
              },
            );
          },
        ),
      ),
    );
  }
}