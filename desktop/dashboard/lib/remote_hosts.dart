import 'package:flutter/material.dart';
import 'remote_observation.dart';
import 'summary_model.dart';

/// Planned targets, not discovered, enrolled or authenticated hosts.
/// No host address or transport is configured by choosing a target.
class RemoteHosts extends StatefulWidget {
  const RemoteHosts({super.key});

  @override
  State<RemoteHosts> createState() => _RemoteHostsState();
}

class _RemoteHostsState extends State<RemoteHosts> with WidgetsBindingObserver {
  final _state = RemoteObservationState<RuntimeSummary>();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    _state.invalidate();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed && mounted) {
      setState(_state.invalidate);
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final selected = _state.host;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text('Management targets', style: theme.textTheme.titleLarge),
        const SizedBox(height: 8),
        const Text(
            'Planned targets · Enrollment and authenticated access pending.'),
        const SizedBox(height: 12),
        for (final host in [
          ('laptop', 'Personal laptop', Icons.laptop_outlined),
          ('vps', 'VPS Mesh', Icons.dns_outlined),
        ]) ...[
          RadioListTile<String>(
            value: host.$1,
            groupValue: selected,
            onChanged: (value) => setState(() => _state.select(value)),
            title: Text(host.$2),
            subtitle: const Text('Not connected'),
            secondary: Icon(host.$3),
            contentPadding: EdgeInsets.zero,
          ),
          const Divider(height: 1),
        ],
        const SizedBox(height: 12),
        Semantics(
          liveRegion: true,
          child: Text(selected == null
              ? 'Choose a planned target.'
              : 'Selected: ${selected == 'laptop' ? 'Personal laptop' : 'VPS Mesh'}. No authenticated connection.'),
        ),
        const SizedBox(height: 8),
        const Text('Host version, capacity and workloads are unobserved.'),
        TextButton.icon(
          onPressed:
              selected == null ? null : () => setState(_state.invalidate),
          icon: const Icon(Icons.link_off),
          label: const Text('Clear selection'),
        ),
      ],
    );
  }
}
