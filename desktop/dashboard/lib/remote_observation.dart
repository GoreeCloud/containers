/// Inert client-side request-generation guard. No transport or authorization.
/// The future authenticated adapter must bind server responses to host/request.
class RemoteObservation<T> {
  final String host, request;
  final T value;
  const RemoteObservation(this.host, this.request, this.value);
}

class RemoteObservationState<T> {
  String? _host;
  int _generation = 0;
  T? _value;
  bool _busy = false;
  String? get host => _host;
  T? get value => _value;
  bool get busy => _busy;

  void select(String? host) {
    _generation++;
    _host = host;
    _value = null;
    _busy = false;
  }

  // Call on session expiry, disconnect, identity change or foreground loss.
  void invalidate() => select(null);

  Future<bool> refresh(
      Future<RemoteObservation<T>> Function(String host, String request)
          read) async {
    final selected = _host;
    if (selected == null || _busy) return false;
    final generation = ++_generation;
    final request = 'read-$generation';
    _value = null;
    _busy = true;
    try {
      final result =
          await read(selected, request).timeout(const Duration(seconds: 5));
      if (_generation != generation || _host != selected) return false;
      if (result.host != selected || result.request != request) return false;
      _value = result.value;
      return true;
    } catch (_) {
      return false;
    } finally {
      if (_generation == generation) _busy = false;
    }
  }
}
