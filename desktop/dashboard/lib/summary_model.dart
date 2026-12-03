import 'dart:convert';

class RuntimeSummary {
  final int total, running, created, stopped, uncertain;
  final bool recoveryRequired;
  const RuntimeSummary(this.total, this.running, this.created, this.stopped,
      this.uncertain, this.recoveryRequired);
  factory RuntimeSummary.parse(String raw, int exitCode) {
    final Object? value = jsonDecode(raw);
    const keys = {
      'readOnly',
      'total',
      'running',
      'created',
      'stopped',
      'uncertain',
      'recoveryRequired',
      'atomicSnapshot',
      'identityIntegrationVerified',
      'deploymentAuthorized'
    };
    if (value is! Map<String, dynamic> ||
        value.length != keys.length ||
        !keys.every(value.containsKey) ||
        value['readOnly'] != true ||
        value['atomicSnapshot'] != false ||
        value['identityIntegrationVerified'] != false ||
        value['deploymentAuthorized'] != false) {
      throw const FormatException('Unexpected runtime summary policy');
    }
    int count(String k) {
      final n = value[k];
      if (n is! int || n < 0 || n > 128) {
        throw const FormatException('Invalid runtime summary counter');
      }
      return n;
    }

    final t = count('total'),
        r = count('running'),
        c = count('created'),
        s = count('stopped'),
        u = count('uncertain');
    if (t != r + c + s + u ||
        value['recoveryRequired'] != (u > 0) ||
        (u == 0 ? exitCode != 0 : exitCode != 1)) {
      throw const FormatException('Inconsistent runtime summary');
    }
    return RuntimeSummary(t, r, c, s, u, u > 0);
  }
}

abstract interface class SummarySource {
  Future<RuntimeSummary> load();
}
