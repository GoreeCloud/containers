import 'dart:convert';

/// Strict, bounded local development report. Not an authenticated response,
/// host inventory, engine version, health proof or deployment permission.
class NativeSessionReport {
  static const scope = 'native-receipt-bound-development-preview';
  static const maxBytes = 2048;
  final int expected, running, stopped;
  const NativeSessionReport._(this.expected, this.running, this.stopped);

  static NativeSessionReport decode(List<int> bytes) {
    Never refuse() =>
        throw const FormatException('Native observation unavailable');
    if (bytes.isEmpty ||
        bytes.length > maxBytes ||
        bytes.any((v) => v < 0 || v > 127)) {
      refuse();
    }
    // Deliberately accept a strict subset of JSON: unescaped ASCII keys and
    // scalar values only. The native encoder always emits this subset.
    // jsonDecode alone would silently discard duplicate object members.
    final raw = ascii.decode(bytes);
    final ws = RegExp(r'[ \t\r\n]*');
    final pair = RegExp(
        r'"([A-Za-z]+)"[ \t\r\n]*:[ \t\r\n]*("[a-z-]+"|true|false|0|[1-9][0-9]{0,2})');
    var pos = 0;
    void skip() => pos = ws.matchAsPrefix(raw, pos)!.end;
    bool take(String ch) {
      skip();
      if (!raw.startsWith(ch, pos)) return false;
      pos += ch.length;
      return true;
    }

    if (!take('{')) refuse();
    final values = <String, String>{};
    while (true) {
      skip();
      final m = pair.matchAsPrefix(raw, pos);
      if (m == null) refuse();
      final key = m.group(1)!;
      if (values.containsKey(key)) refuse();
      values[key] = m.group(2)!;
      pos = m.end;
      if (take('}')) break;
      if (!take(',')) refuse();
    }
    skip();
    if (pos != raw.length || values.length != 9) refuse();
    const required = {
      'scope': '"$scope"',
      'readOnly': 'true',
      'bindingsObserved': 'true',
      'atomicSnapshot': 'false',
      'identityIntegrationVerified': 'false',
      'deploymentAuthorized': 'false',
    };
    for (final field in required.entries) {
      if (values[field.key] != field.value) refuse();
    }
    final e = int.tryParse(values['expected'] ?? '');
    final r = int.tryParse(values['running'] ?? '');
    final s = int.tryParse(values['stopped'] ?? '');
    if (e == null ||
        r == null ||
        s == null ||
        e < 1 ||
        e > 3 ||
        r < 0 ||
        s < 0 ||
        r + s != e) {
      refuse();
    }
    return NativeSessionReport._(e, r, s);
  }
}

/// Future transport MUST independently authenticate and authorize every
/// response. These labels and the local generation guard are correlation
/// only; they are not enrollment, session authority or credentials.
class NativeSessionResponse {
  final String host, resource, request;
  final List<int> bytes;
  NativeSessionResponse(this.host, this.resource, this.request, List<int> bytes)
      : bytes = _boundedCopy(bytes);

  static List<int> _boundedCopy(List<int> bytes) {
    if (bytes.length > NativeSessionReport.maxBytes) {
      throw const FormatException('Native observation unavailable');
    }
    return List<int>.unmodifiable(bytes);
  }
}

class NativeSessionState {
  static final _id = RegExp(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$');
  String? _host, _resource;
  int _generation = 0;
  bool _busy = false;
  NativeSessionReport? _value;

  String? get host => _host;
  String? get resource => _resource;
  bool get busy => _busy;
  NativeSessionReport? get value => _value;

  void select(String host, String resource) {
    invalidate();
    if (!_id.hasMatch(host) || !_id.hasMatch(resource)) return;
    _host = host;
    _resource = resource;
  }

  void invalidate() {
    _generation++;
    _host = null;
    _resource = null;
    _busy = false;
    _value = null;
  }

  Future<bool> refresh(
      Future<NativeSessionResponse> Function(
              String host, String resource, String request)
          read) async {
    final host = _host, resource = _resource;
    if (host == null || resource == null || _busy) return false;
    final generation = ++_generation;
    final request = 'native-$generation';
    _busy = true;
    _value = null;
    try {
      final result = await read(host, resource, request)
          .timeout(const Duration(seconds: 5));
      if (_generation != generation ||
          _host != host ||
          _resource != resource ||
          result.host != host ||
          result.resource != resource ||
          result.request != request) {
        return false;
      }
      _value = NativeSessionReport.decode(result.bytes);
      return true;
    } catch (_) {
      return false;
    } finally {
      if (_generation == generation) _busy = false;
    }
  }
}
