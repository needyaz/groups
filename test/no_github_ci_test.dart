import 'dart:io';

import 'package:test/test.dart';

void main() {
  test('no GitHub Actions workflows remain', () {
    final dir = Directory('.github/workflows');
    expect(dir.existsSync() ? dir.listSync() : [], isEmpty);
  });

  test('no document or Makefile points at a removed workflow', () {
    for (final f in ['Makefile', 'README.md', 'SPEC.md', 'CLAUDE.md']) {
      final text = File(f).readAsStringSync();
      expect(text, isNot(contains('.github/workflows')), reason: f);
      expect(text, isNot(contains('actions/workflows')), reason: f);
    }
  });
}
