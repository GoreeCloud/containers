import 'summary_model.dart';

bool get supportsLocalSummary => false;

class LocalSummarySource
    implements SummarySource, JournalSource, ResourceSource {
  final String cli, cliSha256, socket;
  const LocalSummarySource(this.cli, this.cliSha256, this.socket);
  @override
  Future<RuntimeSummary> load() async =>
      throw const FormatException('Local runtime client requires Linux');
  @override
  Future<JournalSummary> loadJournal() async =>
      throw const FormatException('Local runtime client requires Linux');
  @override
  Future<ResourceSummary> loadResources() async =>
      throw const FormatException('Local runtime client requires Linux');
}
