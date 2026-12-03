import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:goreecloud_containers/main.dart';
import 'package:goreecloud_containers/runtime_summary.dart';

class ResourceFixture implements SummarySource, ResourceSource {
  int calls = 0;
  @override
  Future<RuntimeSummary> load() async =>
      const RuntimeSummary(0, 0, 0, 0, 0, false);
  @override
  Future<ResourceSummary> loadResources() async {
    calls++;
    return const ResourceSummary(
        4, 8589934592, 4294967296, 21474836480, 10737418240);
  }
}

void main() {
  test('strict aggregate resource schema', () {
    const raw =
        '{"readOnly":true,"logicalCPUCount":4,"memoryTotalBytes":100,"memoryAvailableBytes":40,"runtimeFilesystemTotalBytes":500,"runtimeFilesystemAvailableBytes":300,"atomicSnapshot":false,"identityIntegrationVerified":false,"deploymentAuthorized":false}';
    expect(ResourceSummary.parse(raw, 0).cpuCount, 4);
    expect(() => ResourceSummary.parse(raw, 1), throwsFormatException);
    expect(
        () => ResourceSummary.parse(
            raw.replaceFirst(
                '"memoryAvailableBytes":40', '"memoryAvailableBytes":101'),
            0),
        throwsFormatException);
    expect(
        () => ResourceSummary.parse(
            raw.replaceFirst(
                '"deploymentAuthorized":false', '"deploymentAuthorized":true'),
            0),
        throwsFormatException);
  });
  testWidgets('compact resource screen explicit refresh', (tester) async {
    await tester.binding.setSurfaceSize(const Size(390, 844));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final source = ResourceFixture();
    await tester.pumpWidget(ContainersApp(source: source));
    await tester.tap(find.text('Resources'));
    await tester.pumpAndSettle();
    expect(source.calls, 0);
    await tester.ensureVisible(find.text('Refresh resources'));
    await tester.tap(find.text('Refresh resources'));
    await tester.pumpAndSettle();
    expect(source.calls, 1);
    expect(find.text('4.0 GiB available of 8.0 GiB'), findsOneWidget);
    await tester.tap(find.text('Overview'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Resources'));
    await tester.pumpAndSettle();
    expect(find.text('Unavailable'), findsNWidgets(3));
    expect(source.calls, 1);
  });
}
