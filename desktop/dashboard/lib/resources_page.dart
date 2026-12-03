import 'package:flutter/material.dart';
import 'summary_model.dart';

class ResourcesPage extends StatefulWidget {
  final ResourceSource? source;
  const ResourcesPage({super.key, required this.source});
  @override
  State<ResourcesPage> createState() => _ResourcesPageState();
}

class _ResourcesPageState extends State<ResourcesPage>
    with WidgetsBindingObserver {
  ResourceSummary? value;
  bool busy = false, error = false;
  int generation = 0;
  DateTime? observed;
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed && mounted) {
      setState(() {
        generation++;
        value = null;
        observed = null;
        error = false;
      });
    }
  }

  Future<void> refresh() async {
    if (busy || widget.source == null) return;
    final ticket = ++generation;
    setState(() {
      busy = true;
      value = null;
      error = false;
      observed = null;
    });
    try {
      final data = await widget.source!.loadResources();
      if (mounted && generation == ticket) {
        setState(() {
          value = data;
          observed = DateTime.now();
        });
      }
    } catch (_) {
      if (mounted && generation == ticket) {
        setState(() => error = true);
      }
    } finally {
      if (mounted) {
        setState(() => busy = false);
      }
    }
  }

  String gib(int n) => '${(n / 1073741824).toStringAsFixed(1)} GiB';
  Widget meter(String label, String detail, int? total, int? available) {
    return Card(
        child: Padding(
            padding: const EdgeInsets.all(16),
            child:
                Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(label, style: Theme.of(context).textTheme.titleMedium),
              Text(detail, style: Theme.of(context).textTheme.bodySmall),
              const SizedBox(height: 8),
              Text(total == null || available == null
                  ? 'Unavailable'
                  : '${gib(available)} available of ${gib(total)}'),
              if (total != null && available != null) ...[
                const SizedBox(height: 8),
                LinearProgressIndicator(
                    value: (total - available) / total,
                    semanticsLabel: '$label occupied fraction'),
              ]
            ])));
  }

  @override
  Widget build(BuildContext context) {
    final v = value;
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      const Text(
          'Linux host or VM capacity. These are not per-container usage or cgroup limits.'),
      const SizedBox(height: 12),
      if (widget.source == null)
        const Text('No resource connection available.'),
      if (busy) const LinearProgressIndicator(),
      if (error)
        Semantics(
            liveRegion: true,
            child: const Text('Resource observation unavailable or rejected.')),
      if (observed != null) Text('Observed locally: ${observed!.toLocal()}'),
      Card(
          child: ListTile(
              title: const Text('Logical CPUs'),
              subtitle: const Text('Available to the engine process'),
              trailing: Text(v?.cpuCount.toString() ?? 'Unavailable'))),
      meter('Memory', 'Host or VM memory', v?.memoryTotal, v?.memoryAvailable),
      meter('Storage', 'Runtime filesystem capacity, not workload allocation',
          v?.filesystemTotal, v?.filesystemAvailable),
      const SizedBox(height: 12),
      FilledButton.icon(
          onPressed: widget.source == null || busy ? null : refresh,
          icon: const Icon(Icons.refresh),
          label: const Text('Refresh resources')),
    ]);
  }
}
