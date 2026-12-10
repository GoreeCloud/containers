import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:goreecloud_containers/remote_hosts.dart';

void main() {
  testWidgets('planned selection never claims a connection', (tester) async {
    await tester.pumpWidget(const MaterialApp(
      home: Scaffold(body: SingleChildScrollView(child: RemoteHosts())),
    ));
    expect(find.text('Not connected'), findsNWidgets(2));
    expect(find.text('Choose a planned target.'), findsOneWidget);
    await tester.tap(find.text('Personal laptop'));
    await tester.pumpAndSettle();
    expect(find.text('Selected: Personal laptop. No authenticated connection.'),
        findsOneWidget);
    await tester.tap(find.text('VPS Mesh'));
    await tester.pumpAndSettle();
    expect(find.text('Selected: VPS Mesh. No authenticated connection.'),
        findsOneWidget);
    expect(find.text('Host version, capacity and workloads are unobserved.'),
        findsOneWidget);
    await tester.tap(find.text('Clear selection'));
    await tester.pumpAndSettle();
    expect(find.text('Choose a planned target.'), findsOneWidget);
  });

  testWidgets('foreground loss invalidates the selection', (tester) async {
    await tester.pumpWidget(const MaterialApp(
      home: Scaffold(body: SingleChildScrollView(child: RemoteHosts())),
    ));
    await tester.tap(find.text('VPS Mesh'));
    await tester.pumpAndSettle();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pumpAndSettle();
    expect(find.text('Choose a planned target.'), findsOneWidget);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    expect(find.text('Not connected'), findsNWidgets(2));
  });
}
