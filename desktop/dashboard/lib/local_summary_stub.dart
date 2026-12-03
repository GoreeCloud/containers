import 'summary_model.dart';

bool get supportsLocalSummary => false;

class LocalSummarySource implements SummarySource {
  final String cli, cliSha256, socket;
  const LocalSummarySource(this.cli, this.cliSha256, this.socket);
  @override
  Future<RuntimeSummary> load() async =>
      throw const FormatException('Local runtime client requires Linux');
}
