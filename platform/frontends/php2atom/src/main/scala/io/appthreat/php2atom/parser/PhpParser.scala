package io.appthreat.php2atom.parser

import better.files.File
import io.appthreat.php2atom.Config
import io.appthreat.php2atom.parser.Domain.PhpFile
import io.appthreat.x2cpg.parse.ParseReporter
import io.appthreat.x2cpg.utils.{ExecutableLookup, ExternalCommand}
import org.slf4j.LoggerFactory

import java.nio.file.Paths
import scala.util.{Failure, Success, Try}

/** Result of decoding a single AST document produced by the batch generator.
  *
  * @param sourcePath
  *   the source `.php` file this AST corresponds to. When the wrapper carries a `rel_file_path`
  *   provenance key it is resolved against the batch input directory; otherwise the AST json path
  *   is used as a best-effort fallback.
  * @param phpFile
  *   the successfully decoded [[Domain.PhpFile]].
  */
case class BatchParsedFile(sourcePath: String, phpFile: PhpFile)

class PhpParser private (
  phpParserPath: String,
  phpIniPath: String,
  batchGeneratorOverride: Option[String] = None,
  ignoredFilesRegex: String = "",
  excluded: Seq[java.nio.file.Path] = Nil
):

  private val logger = LoggerFactory.getLogger(this.getClass)

  /** Why the per-file generator last failed for a file, by canonical path, so the parse-failure
    * report can name a reason instead of a bare None. The per-file generator prints its errors to
    * stderr or prints nothing at all; before this map existed every one of those failures looked
    * identical from outside.
    */
  private val perFileFailureReasons = new java.util.concurrent.ConcurrentHashMap[String, String]()

  /** The recorded reason the per-file generator last failed for `canonicalPath`, if it did. */
  def failureReasonFor(canonicalPath: String): Option[String] =
      Option(perFileFailureReasons.get(canonicalPath))

  private def rememberFailure(filename: String, reason: => String): Unit =
      if ParseReporter.isEnabled then
        perFileFailureReasons.put(filename, reason)

  /** The argument vector that parses `filename` on its own, with no shell: the file name reaches
    * the parser as it is. A parser reached through the Windows command interpreter is not given a
    * file name holding a character `cmd` interprets. The program names (`node`, `php`) stay bare
    * here: this vector runs through [[ExternalCommand.runProgram]], which resolves them by absolute
    * path before starting anything.
    */
  private[parser] def phpParseCommand(filename: String): Option[Seq[String]] =
    val phpParserCommands = Seq("--with-recovery", "--resolve-names", "-P", "--json-dump")
    val prefix = phpParserPath match
      case path if PhpParser.isNodeScript(path) =>
          // A Node script (phpastgen.js) cannot run under the php interpreter.
          Some(Seq("node", path))
      case "phpastgen" => barePhpastgen
      case _           => Some(Seq("php", "--php-ini", phpIniPath, phpParserPath))
    prefix.flatMap { head =>
        if isCmdHead(head) && filename.exists(PhpParser.CmdMetaChars.contains) then None
        else Some(head ++ phpParserCommands :+ filename)
    }

  /** Milliseconds a capability probe may run before it is killed.
    *
    * The probe is one `node` cold start, but it races the first wave of AST cache misses (thousands
    * of file reads and hashes) on worker threads that start as soon as the pass does; five seconds
    * was regularly lost to that contention on loaded runners, silently demoting whole-directory
    * batch ingestion to the per-file fallback. Thirty seconds still bounds a wedged generator while
    * leaving room for a busy machine.
    */
  private val ProbeTimeoutMs = 30000L

  /** Argument-vector head that launches the batch-capable generator, or `None` when only the
    * per-file parser is available.
    *
    * The batch generator is `phpastgen` — the Node CLI shipped by @appthreat/atom-parsetools —
    * which is a different program from the per-file `php-parse` the parser path may name: a
    * configured php-parse is the LEGACY per-file parser and knows neither `--parser-info` nor
    * `-i/-o`, so probing it can only fail and, worse, leaves the frontend grinding through one
    * interpreter spawn per file (hours for a vendored PHP project on Windows). Resolution order:
    *
    *   - first, the `PHP_ASTGEN_BIN` environment variable naming an existing generator (cdxgen
    *     forwards the installed `phpastgen.js`), launched as [[generatorInvocation]] says;
    *   - then a phpParserPath that already names phpastgen (a Node script, or the bare name);
    *   - otherwise the configured parser script, probed through the php wrapper: the vendored
    *     php-parse fails the probe and the caller parses file by file, while a custom generator
    *     that keeps the php shape still batches.
    *
    * The result is an ARGUMENT VECTOR of absolute paths: the probe and the batch invocation are
    * executed through [[ExternalCommand.runWithResult]] (a `ProcessBuilder`) which starts its first
    * element as given, so every program in the vector is resolved before it is started - a bare
    * name would be looked up in the working directory of this process (the scanned project on
    * Windows) before `PATH`. A project directory containing spaces, quotes, backticks or `$(...)`
    * is therefore passed through verbatim and cannot be word-split or injected.
    *
    * Windows note: `ProcessBuilder` cannot launch the bare name `phpastgen` (`CreateProcess`
    * appends `.exe` only, while the bin shims are `.cmd`), so the generator is resolved once from
    * the absolute `PATH` directories - preferring the package's `phpastgen.js` under the absolute
    * `node`, which keeps the batch invocation interpreter-free - and, failing that, run through the
    * absolute `cmd.exe`. POSIX executes the found script directly. When nothing is found the probe
    * reports no batch generator, and the per-file path fails with a message naming the miss.
    */
  private lazy val batchCommandPrefix: Option[Seq[String]] =
      batchGeneratorOverride
          .orElse(Option(System.getenv(PhpParser.BatchGeneratorEnvVar)))
          .filter(path => File(path).exists())
          .flatMap(generatorInvocation)
          .orElse(phpParserPath match
            case path if PhpParser.isNodeScript(path) =>
                Option.when(File(path).exists())(nodeInvocation(path)).flatten
            case "phpastgen" => barePhpastgen
            case path        => phpInvocation(Seq("--php-ini", phpIniPath, path))
          )

  /** Whether `head` is the Windows command interpreter, whose command line re-parsing is the reason
    * for the metacharacter refusals. The interpreter is named by absolute path in the vectors this
    * class builds.
    */
  private def isCmdHead(head: Seq[String]): Boolean =
      head.headOption.exists { program =>
          program == "cmd" ||
          program.equalsIgnoreCase(ExecutableLookup.windowsCmdPath().toString)
      }

  /** How to launch a generator named by path, every program absolute: a Node script under the
    * absolute `node`, a Windows `.cmd` or `.bat` shim through the absolute `cmd.exe`
    * (`CreateProcess` runs neither by itself), anything else (the npm bin symlink, a native build)
    * directly. `None` when the interpreter a branch needs is not installed.
    */
  private def generatorInvocation(path: String): Option[Seq[String]] =
    val lower = path.toLowerCase
    if PhpParser.isNodeScript(path) then nodeInvocation(path)
    else if scala.util.Properties.isWin && (lower.endsWith(".cmd") || lower.endsWith(".bat")) then
      Some(cmdInvocation(File(path).canonicalPath))
    else Some(Seq(File(path).canonicalPath))

  /** Derive the `phpastgen.js` script path next to a bin shim.
    *
    * A project shim `<node_modules>/.bin/phpastgen.cmd` puts the package at
    * `<node_modules>/@appthreat/atom-parsetools/phpastgen.js`; a global-prefix shim
    * `<prefix>/phpastgen.cmd` puts it at
    * `<prefix>/node_modules/@appthreat/atom-parsetools/phpastgen.js`.
    */
  private def phpastgenJsNear(shimPath: String): Option[String] =
    val shim    = File(shimPath)
    val shimDir = shim.parent
    val candidates = Seq(
      shimDir.parent / "@appthreat" / "atom-parsetools" / "phpastgen.js",
      shimDir / "node_modules" / "@appthreat" / "atom-parsetools" / "phpastgen.js"
    )
    candidates.find(_.exists()).map(_.canonicalPath)

  private lazy val barePhpastgen: Option[Seq[String]] = resolveBarePhpastgen()

  /** The absolute `node` running `script`, or `None` when no Node interpreter is installed outside
    * the scanned project.
    */
  private def nodeInvocation(script: String): Option[Seq[String]] =
      ExecutableLookup.find("node", excluded).map(node => Seq(node.toString, script))

  /** The absolute `php` interpreter with `args`, or `None` when none is installed outside the
    * scanned project.
    */
  private def phpInvocation(args: Seq[String]): Option[Seq[String]] =
      ExecutableLookup.find("php", excluded).map(php => php.toString +: args)

  /** The absolute `cmd.exe` running `target`, for a Windows shim nothing else can start. */
  private def cmdInvocation(target: String): Seq[String] =
      Seq(ExecutableLookup.windowsCmdPath().toString, "/d", "/c", "call", target)

  /** Argument-vector head for the batch generator, always absolute: the probe and the batch run
    * start their first element as given, so a bare name would be looked up in this process's
    * working directory before `PATH`. The generator is found in the absolute `PATH` directories
    * instead. On Windows a `.cmd`/`.bat` shim runs the package's own `phpastgen.js` under `node`
    * when it sits beside it, else through the absolute `cmd.exe`. `None` when no generator is found
    * outside the scanned project; the batch probe then reports no generator and the per-file path
    * reports the miss for every file it is asked to parse.
    */
  private def resolveBarePhpastgen(): Option[Seq[String]] =
      ExecutableLookup.find("phpastgen", excluded) match
        case Some(shim)
            if scala.util.Properties.isWin &&
                Seq(".cmd", ".bat").exists(shim.toString.toLowerCase.endsWith) =>
            phpastgenJsNear(shim.toString) match
              case Some(script) => nodeInvocation(script)
              case None         => Some(cmdInvocation(File(shim).canonicalPath))
        case Some(shim) => Some(Seq(shim.toString))
        case None =>
            logger.debug(
              "phpastgen was not found in the PATH directories outside the scanned project"
            )
            None

  /** Argument vector for the capability probe, when a batch generator is available. */
  private def parserInfoCommand: Option[Seq[String]] =
      batchCommandPrefix.map(_ :+ "--parser-info")

  /** Argument vector for batch mode: `<bin> -i <inputDir> -o <outputDir>`, asking the generator for
    * every PHP file under the input (see [[PhpParser.CompleteTreeArgs]]).
    *
    * A generator reached through `cmd /c` has its arguments re-parsed by `cmd`, so a directory
    * whose name holds a character `cmd` interprets is never handed to it: the files are parsed one
    * by one instead.
    */
  private def batchCommand(inputDir: String, outputDir: String): Option[Seq[String]] =
      batchCommandPrefix.flatMap { prefix =>
          if isCmdHead(prefix) &&
            Seq(inputDir, outputDir).exists(_.exists(PhpParser.CmdMetaChars.contains))
          then
            logger.debug(
              s"Not batching '$inputDir' through cmd: the path holds characters cmd would interpret."
            )
            None
          else
            // Files the frontend ignores (a Composer `vendor/` tree) are never parsed: the
            // generator takes the same pattern, which it tests against the path relative to the
            // input. Through `cmd` a pattern holding its metacharacters cannot be passed safely;
            // the generator then parses everything and the pass skips the ignored files.
            val exclude =
                Option.when(
                  ignoredFilesRegex.nonEmpty &&
                      !(isCmdHead(prefix) &&
                          ignoredFilesRegex.exists(PhpParser.CmdMetaChars.contains))
                )(ignoredFilesRegex)
            Some(
              prefix ++ Seq("-i", inputDir, "-o", outputDir) ++
                  PhpParser.completeTreeArgs(exclude)
            )
      }

  /** Capability probe.
    *
    * Invokes the generator's `--parser-info` and returns `true` ONLY when the output contains a
    * `Generator version:` line. The probe is treated as FAILED (returns `false`) on any of:
    *   - no batch generator being resolvable at all,
    *   - a non-zero exit / exception from the underlying command,
    *   - no `Generator version:` line in the output,
    *   - the probe not returning within [[ProbeTimeoutMs]] (the process is destroyed).
    */
  def supportsBatch: Boolean =
      parserInfoCommand match
        case Some(command) =>
            val result = ExternalCommand.runWithResult(command, ".", timeoutMillis = ProbeTimeoutMs)
            if result.timedOut then
              logger.debug(
                s"Capability probe timed out after ${ProbeTimeoutMs}ms: ${command.mkString(" ")}"
              )
              false
            else
              result.exitCode == 0 && result.stdOut.exists(_.contains("Generator version:"))
        case None =>
            false

  /** Directory-batch ingestion with per-file isolation.
    *
    * Runs the generator once in batch mode (`<bin> -i <inputDir> -o <outputDir>`), then reads every
    * `*.json` document under `outputDir`. `*.jsonl` files (side-records such as
    * `phpastgen_manifest.jsonl`) are SKIPPED — they are not AST documents.
    *
    * Each AST json is decoded independently via [[Domain.fromJson]]. On an INDIVIDUAL decode
    * failure the offending file is excluded from the result and a diagnostic naming the file and
    * the reason is logged, but the directory as a whole is never aborted.
    *
    * @return
    *   the successfully decoded files paired with their resolved source paths. When the batch
    *   command itself fails to run, an empty sequence is returned (callers can then fall back to
    *   the per-file path — see [[parseInput]]).
    */
  def parseDirectory(inputDir: String, outputDir: String): Seq[BatchParsedFile] =
    val inDir  = File(inputDir).canonicalPath
    val outDir = File(outputDir)
    outDir.createDirectoryIfNotExists(createParents = true)
    val outDirPath = outDir.canonicalPath

    batchCommand(inDir, outDirPath) match
      case Some(command) =>
          ExternalCommand.runWithResult(command, inDir).toTry match
            case Success(_) =>
                collectBatchAsts(inDir, outDir)
            case Failure(exception) =>
                logger.debug(
                  s"Batch generation failed for input '$inDir' -> '$outDirPath': ${exception.getMessage}"
                )
                Seq.empty
      case None =>
          Seq.empty

  /** Read and decode every AST `*.json` under `outputDir`, isolating per-file decode failures. */
  private def collectBatchAsts(inputDir: String, outputDir: File): Seq[BatchParsedFile] =
      if !outputDir.exists then
        logger.debug(s"Batch output directory does not exist: ${outputDir.canonicalPath}")
        Seq.empty
      else
        val jsonFiles = outputDir.listRecursively
            .filter(_.isRegularFile)
            .filter(f => f.extension.contains(".json")) // `.json` only; `.jsonl` is excluded here
            .toList

        jsonFiles.flatMap { astFile =>
            decodeAstFile(astFile, inputDir) match
              case Right(parsed) =>
                  Some(parsed)
              case Left(reason) =>
                  // Per-file isolation: skip only this file's contribution and keep going. At
                  // debug like every lost-file message: the per-file fallback may still parse the
                  // file, so this is not something a default run should be told about loudly.
                  logger.debug(s"Skipping AST file '${astFile.canonicalPath}': $reason")
                  None
        }
  end collectBatchAsts

  /** Decode a single AST json document, resolving its source path from the wrapper's
    * `rel_file_path` provenance (falling back to the AST file path). Returns `Left(reason)` on any
    * read/parse/decode failure so the caller can isolate it.
    */
  private def decodeAstFile(astFile: File, inputDir: String): Either[String, BatchParsedFile] =
      for
        rawJson <- Try(astFile.contentAsString).toEither.left.map(e =>
            s"could not read file: ${e.getMessage}"
        )
        jsonValue <- Try(ujson.read(rawJson)).toEither.left.map(e =>
            s"invalid JSON: ${e.getMessage}"
        )
        phpFile <- Try(Domain.fromJson(jsonValue)).toEither.left.map(e =>
            s"AST decode failed: ${e.getMessage}"
        )
      yield
        val sourcePath = phpFile.provenance.relFilePath match
          case Some(rel) if rel.nonEmpty =>
              File(inputDir, rel).pathAsString
          case _ =>
              astFile.pathAsString
        BatchParsedFile(sourcePath, phpFile)

  def parseFile(inputPath: String, phpIniOverride: Option[String]): Option[PhpFile] =
    val inputFile      = File(inputPath)
    val inputFilePath  = inputFile.canonicalPath
    val inputDirectory = inputFile.parent.canonicalPath

    val result = phpParseCommand(inputFilePath) match
      case Some(command) =>
          ExternalCommand.runProgram(
            command.head,
            command.tail,
            inputDirectory,
            separateStdErr = true,
            excluded = excluded
          )
      case None =>
          Failure(
            new IllegalArgumentException(
              if inputFilePath.exists(PhpParser.CmdMetaChars.contains) then
                "the path holds characters cmd would interpret"
              else
                "phpastgen was not found in the PATH directories outside the scanned project"
            )
          )

    result match
      case Success(output) =>
          processParserOutput(output, inputFilePath)

      case Failure(exception) =>
          // the message is the generator's stderr
          rememberFailure(inputFilePath, s"generator run failed: ${exception.getMessage}")
          None
  end parseFile

  private def processParserOutput(output: Seq[String], filename: String): Option[PhpFile] =
    val maybeJson =
        linesToJsonValue(output, filename)
    maybeJson.flatMap(jsonValueToPhpFile(_, filename))

  private def linesToJsonValue(lines: Seq[String], filename: String): Option[ujson.Value] =
    // The generator emits either a bare JSON array (older passthrough) or the new wrapper object
    // `{ "ast": [...], ...provenance }`. Skip any leading non-JSON banner lines and start at the
    // first line that opens either shape, so chen stays compatible with both generators
    // (backward + forward compatible). `Domain.fromJson` then unwraps `ast`.
    val jsonLines = lines.dropWhile(line => !line.startsWith("[") && !line.startsWith("{"))

    if jsonLines.isEmpty then
      rememberFailure(filename, "the generator printed no JSON")
      None
    else
      val jsonString = jsonLines.mkString("\n")
      Try(ujson.read(jsonString)) match
        case Success(value) => Some(value)
        case Failure(e) =>
            rememberFailure(filename, s"invalid JSON from the generator: ${e.getMessage}")
            None

  private def jsonValueToPhpFile(json: ujson.Value, filename: String): Option[PhpFile] =
      Try(Domain.fromJson(json)) match
        case Success(phpFile) => Some(phpFile)

        case Failure(e) =>
            rememberFailure(filename, s"AST decode failed: ${e.getMessage}")
            None

  /** Top-level ingestion entry that chooses batch vs. legacy per-file based on the capability
    * probe.
    *
    * When [[supportsBatch]] returns `true` the whole input directory is parsed in one batch pass
    * via [[parseDirectory]]. Otherwise — probe failure/timeout, or a batch that produced no
    * decodable output — ingestion falls back to the legacy per-file `--json-dump` stdout path,
    * invoking [[parseFile]] for each supplied file. The legacy passthrough therefore keeps working
    * unchanged.
    *
    * @param inputDir
    *   the batch input directory (used only for the batch path).
    * @param outputDir
    *   the directory batch AST documents are written to (used only for the batch path).
    * @param files
    *   the individual `.php` files to parse; used to drive the per-file fallback and to key results
    *   when batch output does not carry a resolvable source path.
    * @param phpIniOverride
    *   optional php.ini override forwarded to the per-file path.
    * @return
    *   decoded files paired with their source paths. Batch and fallback produce the same shape so
    *   callers are agnostic to which path ran.
    *
    * Note: `io.appthreat.php2atom.passes.AstCreationPass` drives [[supportsBatch]] and
    * [[parseDirectory]] directly rather than calling this method, because it must keep its per-file
    * AST caching (and per-file fallback) inside `runOnPart`. This entry point remains the
    * one-call-does-everything variant for callers that want the whole input decoded eagerly.
    */
  def parseInput(
    inputDir: String,
    outputDir: String,
    files: Seq[String],
    phpIniOverride: Option[String]
  ): Seq[BatchParsedFile] =
      if supportsBatch then
        val batchResults = parseDirectory(inputDir, outputDir)
        if batchResults.nonEmpty then
          batchResults
        else
          // Distinct from the "old generator, no batch support" case below: the generator DID
          // advertise batch support, so producing nothing means the batch run itself is broken
          // (crash, unwritable output dir, undecodable documents). Warn so it is not mistaken for
          // an expected legacy fallback.
          logger.warn(
            s"Batch mode is supported by the generator but produced no decodable AST documents " +
                s"for input '$inputDir' (output '$outputDir'); falling back to per-file parsing."
          )
          parseFilesIndividually(inputDir, files, phpIniOverride)
      else
        logger.debug("Batch mode unsupported by generator; using per-file parsing.")
        parseFilesIndividually(inputDir, files, phpIniOverride)
  end parseInput

  /** Legacy per-file fallback: parse each file via [[parseFile]], isolating per-file failures. */
  private def parseFilesIndividually(
    inputDir: String,
    files: Seq[String],
    phpIniOverride: Option[String]
  ): Seq[BatchParsedFile] =
      files.flatMap { file =>
          parseFile(file, phpIniOverride) match
            case Some(phpFile) =>
                Some(BatchParsedFile(File(file).canonicalPath, phpFile))
            case None =>
                logger.debug(s"Could not parse file $file. Results will be missing!")
                ParseReporter.record(
                  ParseReporter.Frontend.Php,
                  ParseReporter.relativeTo(File(inputDir).canonicalPath, File(file).canonicalPath),
                  ParseReporter.Outcome.Unparsed,
                  ParseReporter.Stage.Parse,
                  failureReasonFor(File(file).canonicalPath)
                      .getOrElse("the generator produced no AST for this file")
                )
                None
      }
end PhpParser

object PhpParser:

  val PhpParserBinEnvVar = "PHP_PARSER_BIN"

  /** Environment variable naming the batch-capable generator, usually the installed `phpastgen.js`,
    * forwarded by callers such as cdxgen that know where it is installed. Unlike
    * [[PhpParserBinEnvVar]], which names the per-file `php-parse`, this one selects the generator
    * used for batch ingestion. Unset means "resolve phpastgen from PATH/the default".
    */
  val BatchGeneratorEnvVar = "PHP_ASTGEN_BIN"

  /** Batch arguments that make the generator cover every file this frontend enumerates.
    *
    * phpastgen skips `vendor/` and `node_modules/` and, by default, excludes paths starting with
    * `test`, `Test` or `vendor`. A dependency that is never parsed leaves a gap in every data flow
    * and slice that passes through it, so `--include-vendor` asks for the dependency trees and an
    * exclusion regex that cannot match (`\b\B`, which also holds nothing `cmd` interprets) lifts
    * the default. A generator older than `--include-vendor` ignores the flag; the files it skips
    * are then parsed one by one, so the result is the same, only slower.
    */
  val CompleteTreeArgs: Seq[String] = completeTreeArgs(None)

  /** [[CompleteTreeArgs]] with the files the frontend ignores left out. */
  def completeTreeArgs(excludeRegex: Option[String]): Seq[String] =
      Seq("--include-vendor", "--exclude", excludeRegex.getOrElse("\\b\\B"))

  /** Characters `cmd.exe` interprets on a command line. */
  private[parser] val CmdMetaChars: Set[Char] =
      Set('&', '|', '<', '>', '^', '%', '!', '"', '(', ')')

  private[parser] def isNodeScript(path: String): Boolean =
      Seq(".js", ".mjs", ".cjs").exists(path.toLowerCase.endsWith)

  private lazy val defaultPhpIni: String =
    val tmpIni = File.newTemporaryFile(suffix = "-php.ini").deleteOnExit()
    tmpIni.writeText("memory_limit = -1")
    tmpIni.canonicalPath

  private def defaultPhpParserBin: String =
    // In a GraalVM native image getCodeSource.getLocation is null, and a classpath layout
    // without a php2atom segment makes indexOf return -1 (substring would throw); either
    // would kill getParser where a plain "phpastgen" default keeps the frontend alive.
    val builtInGen = Try {
        val dir = Paths
            .get(this.getClass.getProtectionDomain.getCodeSource.getLocation.toURI)
            .toAbsolutePath.toString
        val fixedDir = new java.io.File(dir.substring(0, dir.indexOf("php2atom"))).toString
        Paths.get(fixedDir, "php2atom", "vendor", "bin", "php-parse").toAbsolutePath.toString
    }.toOption
    builtInGen.filter(p => File(p).exists()).getOrElse("phpastgen")

  private def configOverrideOrDefaultPath(
    identifier: String,
    maybeOverride: Option[String],
    defaultValue: => String
  ): Option[String] =
    val pathString = maybeOverride match
      case Some(overridePath) if overridePath.nonEmpty =>
          overridePath
      case _ =>
          defaultValue

    File(pathString) match
      case file if file.exists() && file.isRegularFile(using File.LinkOptions.follow) =>
          Some(file.canonicalPath)
      case _ => Some(defaultValue)

  private def maybePhpParserPath(config: Config): Option[String] =
    val phpParserPathOverride =
        config.phpParserBin
            .orElse(Option(System.getenv(PhpParserBinEnvVar)))

    configOverrideOrDefaultPath("PhpParserBin", phpParserPathOverride, defaultPhpParserBin)

  private def maybePhpIniPath(config: Config): Option[String] =
      configOverrideOrDefaultPath("PhpIni", config.phpIni, defaultPhpIni)

  def getParser(config: Config): Option[PhpParser] =
      for (
        phpParserPath <- maybePhpParserPath(config);
        phpIniPath    <- maybePhpIniPath(config)
      )
          yield new PhpParser(
            phpParserPath,
            phpIniPath,
            None,
            Option(config.ignoredFilesRegex).map(_.toString).getOrElse(""),
            Seq(Paths.get(config.inputPath))
          )

  /** Construct a parser directly from an explicit binary + ini pair.
    *
    * Primarily a testing seam for the batch/probe/fallback paths: it lets tests point the parser at
    * a stub generator without going through [[Config]] resolution. The public behaviour of
    * [[getParser]] is unchanged. `batchGeneratorOverride` stands in for the
    * [[BatchGeneratorEnvVar]] environment variable (which cannot be mutated in-JVM for tests).
    */
  def fromPaths(
    phpParserPath: String,
    phpIniPath: String,
    batchGeneratorOverride: Option[String] = None,
    ignoredFilesRegex: String = ""
  ): PhpParser =
      new PhpParser(phpParserPath, phpIniPath, batchGeneratorOverride, ignoredFilesRegex)
end PhpParser
