import 'dart:async';
import 'package:flutter_test/flutter_test.dart';
import 'package:goreecloud_containers/remote_observation.dart';

void main() {
  test('late laptop response cannot overwrite VPS observation', () async {
    final state = RemoteObservationState<int>();
    final old = Completer<RemoteObservation<int>>();
    state.select('laptop');
    final pending = state.refresh((host, request) => old.future);
    state.select('vps');
    expect(
        await state.refresh((h, r) async => RemoteObservation(h, r, 2)), true);
    old.complete(const RemoteObservation('laptop', 'read-2', 1));
    expect(await pending, false);
    expect(state.host, 'vps');
    expect(state.value, 2);
    expect(state.busy, false);
  });
  test('wrong host and request cannot populate observation', () async {
    final state = RemoteObservationState<int>()..select('laptop');
    expect(await state.refresh((h, r) async => RemoteObservation('vps', r, 1)),
        false);
    expect(state.value, isNull);
    expect(
        await state.refresh((h, r) async => RemoteObservation(h, 'wrong', 1)),
        false);
    expect(state.value, isNull);
  });
  test('invalidation clears values and refuses in-flight completion', () async {
    final state = RemoteObservationState<int>()..select('laptop');
    expect(
        await state.refresh((h, r) async => RemoteObservation(h, r, 3)), true);
    final old = Completer<RemoteObservation<int>>();
    final pending = state.refresh((h, r) => old.future);
    state.invalidate();
    old.complete(const RemoteObservation('laptop', 'read-3', 4));
    expect(await pending, false);
    expect(state.value, isNull);
    expect(state.host, isNull);
    expect(state.busy, false);
  });
  test('failed observation clears prior value', () async {
    final state = RemoteObservationState<int>()..select('vps');
    await state.refresh((h, r) async => RemoteObservation(h, r, 3));
    expect(await state.refresh((h, r) async => throw StateError('private')),
        false);
    expect(state.value, isNull);
  });
}
