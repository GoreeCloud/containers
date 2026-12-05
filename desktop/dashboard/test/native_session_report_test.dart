import 'dart:async';
import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:goreecloud_containers/native_session_report.dart';

const sample =
    '{"scope":"native-receipt-bound-development-preview","readOnly":true,"expected":3,"running":3,"stopped":0,"bindingsObserved":true,"atomicSnapshot":false,"identityIntegrationVerified":false,"deploymentAuthorized":false}';

void main() {
  test('bounds response before copying and retains immutable bytes', () {
    expect(() => NativeSessionResponse('h', 's', 'r', List.filled(2049, 0)),
        throwsFormatException);
    final bytes = utf8.encode(sample);
    final result = NativeSessionResponse('h', 's', 'r', bytes);
    bytes[0] = 0;
    expect(NativeSessionReport.decode(result.bytes).running, 3);
    expect(() => result.bytes[0] = 0, throwsUnsupportedError);
  });

  test('decodes one native session, not host inventory', () {
    final r = NativeSessionReport.decode(utf8.encode(sample));
    expect([r.expected, r.running, r.stopped], [3, 3, 0]);
  });
  test('refuses duplicates, null, trailing, unsafe scope and inconsistent data',
      () {
    for (final raw in [
      sample.replaceFirst('"expected":3', '"expected":3,"expected":3'),
      sample.replaceFirst('"expected":3', '"Expected":3'),
      sample.replaceFirst('"expected":3', '"expected":null'),
      sample.replaceFirst('"expected":3', '"expected":3.0'),
      sample.replaceFirst('"expected":3', '"expected":03'),
      sample.replaceFirst('"expected":3,', ''),
      sample.replaceFirst('"running":3', '"running":2'),
      sample.replaceFirst('"expected":3', '"expected":0'),
      sample.replaceFirst('"atomicSnapshot":false', '"atomicSnapshot":true'),
      sample.replaceFirst('"identityIntegrationVerified":false',
          '"identityIntegrationVerified":true'),
      sample.replaceFirst(
          '"deploymentAuthorized":false', '"deploymentAuthorized":true'),
      sample.replaceFirst('"readOnly":true', '"readOnly":false'),
      sample.replaceFirst(
          '"bindingsObserved":true', '"bindingsObserved":false'),
      sample.replaceFirst(NativeSessionReport.scope, 'host-wide'),
      sample.replaceFirst('"expected":3', '"expected":3,"receipt":"private"'),
      '${sample}{}',
      sample.replaceFirst('}', ',}'),
      List.filled(2049, ' ').join(),
    ]) {
      expect(() => NativeSessionReport.decode(utf8.encode(raw)),
          throwsFormatException);
    }
    expect(() => NativeSessionReport.decode([255]), throwsFormatException);
  });
  test('same host resource switch rejects late observation', () async {
    final state = NativeSessionState()..select('laptop', 'session-a');
    final old = Completer<NativeSessionResponse>();
    final pending = state.refresh((h, s, r) => old.future);
    state.select('laptop', 'session-b');
    expect(
        await state.refresh((h, s, r) async =>
            NativeSessionResponse(h, s, r, utf8.encode(sample))),
        true);
    old.complete(NativeSessionResponse(
        'laptop', 'session-a', 'native-2', utf8.encode(sample)));
    expect(await pending, false);
    expect(state.resource, 'session-b');
    expect(state.value?.running, 3);
  });
  test('wrong host, resource, request, malformed data and invalidation clear',
      () async {
    final state = NativeSessionState()..select('vps', 'session-a');
    for (final wrong in ['host', 'resource', 'request', 'bytes']) {
      expect(
          await state.refresh((h, s, r) async => NativeSessionResponse(
              wrong == 'host' ? 'laptop' : h,
              wrong == 'resource' ? 'other' : s,
              wrong == 'request' ? 'other' : r,
              utf8.encode(wrong == 'bytes' ? '{}' : sample))),
          false);
      expect(state.value, isNull);
    }
    final pending = state.refresh((h, s, r) async {
      state.invalidate();
      return NativeSessionResponse(h, s, r, utf8.encode(sample));
    });
    expect(await pending, false);
    expect(state.value, isNull);
    expect(state.busy, false);
    state.select('vps', '../private');
    expect(state.host, isNull);
  });
}
