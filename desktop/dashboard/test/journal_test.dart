import 'package:flutter_test/flutter_test.dart';
import 'package:goreecloud_containers/main.dart';
import 'package:goreecloud_containers/runtime_summary.dart';

class JournalFixture implements SummarySource, JournalSource {
  int calls = 0;
  @override
  Future<RuntimeSummary> load() async =>
      const RuntimeSummary(0, 0, 0, 0, 0, false);
  @override
  Future<JournalSummary> loadJournal() async {
    calls++;
    return const JournalSummary(2, 1, 0, 1, 0, true);
  }
}

void main() {
  test('journal strict schema, bounds and policy', () {
    const raw =
        '{"readOnly":true,"pendingCount":2,"pendingCreate":1,"pendingStart":0,"pendingStop":1,"pendingDelete":0,"recoveryRequired":true,"runtimeStateVerified":false}';
    expect(JournalSummary.parse(raw, 1).pending, 2);
    expect(() => JournalSummary.parse(raw, 0), throwsFormatException);
    expect(
        () => JournalSummary.parse(
            raw.replaceFirst('"pendingCount":2', '"pendingCount":3'), 1),
        throwsFormatException);
    expect(
        () => JournalSummary.parse(
            raw.replaceFirst(
                '"runtimeStateVerified":false', '"runtimeStateVerified":true'),
            1),
        throwsFormatException);
  });
  testWidgets('journal explicit observation and clear on navigation',
      (tester) async {
    final source = JournalFixture();
    await tester.pumpWidget(ContainersApp(source: source));
    await tester.tap(find.text('Recovery'));
    await tester.pumpAndSettle();
    expect(source.calls, 0);
    await tester.ensureVisible(find.text('Refresh recovery journal'));
    await tester.tap(find.text('Refresh recovery journal'));
    await tester.pumpAndSettle();
    expect(source.calls, 1);
    expect(
        find.text(
            'Pending operations require recovery review. No repair performed.'),
        findsOneWidget);
    await tester.tap(find.text('Overview'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Recovery'));
    await tester.pumpAndSettle();
    expect(find.text('Unavailable'), findsNWidgets(5));
    expect(source.calls, 1);
  });
}
