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

/// Aggregate pending-operation census, not verified live workload state.
class JournalSummary {
  final int pending, create, start, stop, delete;
  final bool recoveryRequired;
  const JournalSummary(this.pending, this.create, this.start, this.stop,
      this.delete, this.recoveryRequired);
  factory JournalSummary.parse(String raw, int exitCode) {
    final value = jsonDecode(raw);
    const keys = {
      'readOnly',
      'pendingCount',
      'pendingCreate',
      'pendingStart',
      'pendingStop',
      'pendingDelete',
      'recoveryRequired',
      'runtimeStateVerified'
    };
    if (value is! Map<String, dynamic> ||
        value.length != keys.length ||
        !keys.every(value.containsKey) ||
        value['readOnly'] != true ||
        value['runtimeStateVerified'] != false) {
      throw const FormatException('Unexpected recovery census policy');
    }
    int count(String key) {
      final n = value[key];
      if (n is! int || n < 0 || n > 1024) {
        throw const FormatException('Invalid recovery census count');
      }
      return n;
    }

    final total = count('pendingCount'),
        c = count('pendingCreate'),
        s = count('pendingStart'),
        t = count('pendingStop'),
        d = count('pendingDelete');
    if (total != c + s + t + d ||
        value['recoveryRequired'] != (total > 0) ||
        exitCode != (total > 0 ? 1 : 0)) {
      throw const FormatException('Inconsistent recovery census');
    }
    return JournalSummary(total, c, s, t, d, total > 0);
  }
}

abstract interface class JournalSource {
  Future<JournalSummary> loadJournal();
}

class ResourceSummary {
  final int cpuCount,
      memoryTotal,
      memoryAvailable,
      filesystemTotal,
      filesystemAvailable;
  const ResourceSummary(this.cpuCount, this.memoryTotal, this.memoryAvailable,
      this.filesystemTotal, this.filesystemAvailable);
  factory ResourceSummary.parse(String raw, int code) {
    final value = jsonDecode(raw);
    const keys = {
      'readOnly',
      'logicalCPUCount',
      'memoryTotalBytes',
      'memoryAvailableBytes',
      'runtimeFilesystemTotalBytes',
      'runtimeFilesystemAvailableBytes',
      'atomicSnapshot',
      'identityIntegrationVerified',
      'deploymentAuthorized'
    };
    if (code != 0 ||
        value is! Map<String, dynamic> ||
        value.length != keys.length ||
        !keys.every(value.containsKey) ||
        value['readOnly'] != true ||
        value['atomicSnapshot'] != false ||
        value['identityIntegrationVerified'] != false ||
        value['deploymentAuthorized'] != false) {
      throw const FormatException('Unexpected resource observation policy');
    }
    int count(String k) {
      final n = value[k];
      if (n is! int || n < 0 || n > 1125899906842624) {
        throw const FormatException('Invalid resource count');
      }
      return n;
    }

    final cpu = count('logicalCPUCount'),
        mt = count('memoryTotalBytes'),
        ma = count('memoryAvailableBytes'),
        ft = count('runtimeFilesystemTotalBytes'),
        fa = count('runtimeFilesystemAvailableBytes');
    if (cpu < 1 || cpu > 65536 || mt < 1 || ft < 1 || ma > mt || fa > ft) {
      throw const FormatException('Inconsistent resource observation');
    }
    return ResourceSummary(cpu, mt, ma, ft, fa);
  }
}

abstract interface class ResourceSource {
  Future<ResourceSummary> loadResources();
}
