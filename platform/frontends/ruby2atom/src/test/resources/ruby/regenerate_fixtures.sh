#!/usr/bin/env bash
# Regenerates the committed rbastgen JSON for every fixture .rb in this directory.
# Usage: ./regenerate_fixtures.sh /path/to/ruby_ast_gen [ruby2atom-src-test-resources/ruby]
#
# Requires a ruby_ast_gen checkout at the version recorded in README.md, with `bundle exec`
# able to resolve its Gemfile.
set -euo pipefail

AST_GEN_REPO="${1:?usage: regenerate_fixtures.sh /path/to/ruby_ast_gen [target-dir]}"
TARGET_DIR="${2:-$(cd "$(dirname "$0")" && pwd)}"

WORK_DIR="$(mktemp -d)"
WORK_DIR_TRUNCATED="$(mktemp -d)"
WORK_DIR_PROGRAMS=""
trap 'rm -rf "$WORK_DIR" "$WORK_DIR_TRUNCATED" ${WORK_DIR_PROGRAMS:+"$WORK_DIR_PROGRAMS"}' EXIT

pushd "$AST_GEN_REPO" >/dev/null

# chen invokes the generator in directory mode (`rbastgen -i <dir> -o <out>`), so the fixtures
# must be generated that way too: in single-file mode `rel_file_path` is the basename, which
# would silently rewrite `models/user.rb` to `user.rb` and break require resolution.
# The truncation fixture needs a second run at --max-depth 3.
bundle exec ruby exe/ruby_ast_gen -i "$TARGET_DIR" -o "$WORK_DIR" -e ZZZNOMATCH
bundle exec ruby exe/ruby_ast_gen -i "$TARGET_DIR" -o "$WORK_DIR_TRUNCATED" -e ZZZNOMATCH --max-depth 3
cp "$WORK_DIR_TRUNCATED/nested/truncated.rb.json" "$WORK_DIR/nested/truncated.rb.json"

# The programs of dataflow/programs.txt. Each line has the files of one: [{"path": ..., "ast": ...}]
PROGRAMS="$TARGET_DIR/../dataflow/programs"
WORK_DIR_PROGRAMS="$(mktemp -d)"
bundle exec ruby - "$PROGRAMS.txt" "$WORK_DIR_PROGRAMS" <<'SPLIT'
require "fileutils"
programs = []
File.foreach(ARGV[0], chomp: true) do |line|
  text = line[2..]
  if line.match?(/\A[+-] /)
    path, first = text.match(/\A@(\S+) ?(.*)/)&.captures || ["program.rb", text]
    programs << [[path, [first]]]
  elsif line.start_with?("  === ")
    programs.last << [line.delete_prefix("  === "), []]
  elsif line.start_with?("  ")
    programs.last.last[1] << text
  end
end
programs.each_with_index do |files, number|
  files.each do |path, lines|
    file = File.join(ARGV[1], "in", format("%04d", number), path)
    FileUtils.mkdir_p(File.dirname(file))
    File.write(file, lines.join("\n") + "\n")
  end
end
SPLIT
bundle exec ruby exe/ruby_ast_gen -i "$WORK_DIR_PROGRAMS/in" -o "$WORK_DIR_PROGRAMS/out" -e ZZZNOMATCH
# the path of a source is put in when a test reads it, and `__FILE__` holds no temporary folder
bundle exec ruby -rjson -e '
  out = File.join(ARGV[0], "out")
  Dir[File.join(out, "[0-9]*")].sort.each do |program|
    files = Dir[File.join(program, "**", "*.json")].sort.map do |file|
      path = file.delete_prefix("#{program}/").delete_suffix(".json")
      text = File.read(file).gsub("#{ARGV[0]}/in/#{File.basename(program)}/", "/program/")
      ast = JSON.parse(text).merge("file_path" => path, "rel_file_path" => path)
      {path: path, ast: ast}
    end
    puts JSON.generate(files)
  end
' "$WORK_DIR_PROGRAMS" > "$PROGRAMS.jsonl"

popd >/dev/null

# rbastgen writes <name>.rb.json; overwrite the committed copies in place.
find "$WORK_DIR" -name '*.rb.json' -print0 |
  while IFS= read -r -d '' generated; do
    rel="${generated#"$WORK_DIR"/}"
    cp "$generated" "$TARGET_DIR/$rel"
  done

echo "Regenerated fixtures under $TARGET_DIR"
