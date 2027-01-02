package io.appthreat.php2atom.parser

import better.files.File
import io.appthreat.php2atom.Config
import io.appthreat.php2atom.parser.Domain.PhpFile
import io.appthreat.x2cpg.parse.ParseReporter
import io.appthreat.x2cpg.utils.{ExecutableLookup, ExternalCommand, JavaScriptTool}
import org.slf4j.LoggerFactory

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import scala.util.{Failure, Success, Try, Using}

/** Result of decoding a single AST document produced by the batch generator.
  *
  * @param sourcePath
  *   the source file this AST corresponds to. When the wrapper carries a `rel_file_path` provenance
  *   key it is resolved against the batch input directory; otherwise the AST json path is used as a
  *   best-effort fallback.
  * @param phpFile
  *   the successfully decoded [[Domain.PhpFile]].
  */
case class BatchParsedFile(sourcePath: String, phpFile: PhpFile)

/** The AST documents of one batch run, read when they are asked for. A decoded AST takes many times
  * the memory of its source, so those of a whole project are not held at once.
  *
  * Safe to use from several threads.
  */
class BatchOutput private[parser] (
  inputDir: String,
  outputDir: File,
  decode: File => Option[BatchParsedFile]
):

  private val documents: List[File] = PhpParser.astDocumentsIn(outputDir)

  def size: Int        = documents.size
  def isEmpty: Boolean = documents.isEmpty

  /** The AST of a source file given by its canonical path, or `None` when the run has none. */
  def astOf(sourcePath: String): Option[PhpFile] =
      namedAfter(sourcePath).filter(_.isRegularFile).flatMap(decode)
          .filter(parsed => canonical(parsed.sourcePath).contains(sourcePath))
          .orElse(documentsByContent.get(sourcePath).flatMap(decode))
          .map(_.phpFile)

  /** Where phpastgen writes the AST of a source file: `src/a.php` becomes `src/a.php.json`. */
  private def namedAfter(sourcePath: String): Option[File] =
      Try(File(inputDir).relativize(File(sourcePath)).toString).toOption
          .filterNot(_.startsWith(".."))
          .map(relative => File(outputDir, s"$relative.json"))

  /** The documents that are not named after a source file, by the canonical path of the source each
    * of them states: those of another generator, and those of links to a file.
    */
  private lazy val documentsByContent: Map[String, File] =
      documents.filterNot { document =>
        val relative = outputDir.relativize(document).toString.stripSuffix(".json")
        canonical(File(inputDir, relative).pathAsString).exists(source =>
            File(source).exists && namedAfter(source).contains(document)
        )
      }.flatMap(document =>
          decode(document).flatMap(parsed => canonical(parsed.sourcePath)).map(_ -> document)
      ).toMap

  private def canonical(path: String): Option[String] = Try(File(path).canonicalPath).toOption
end BatchOutput

class PhpParser private (
  phpParserPath: String,
  phpIniPath: String,
  batchGeneratorOverride: Option[String] = None,
  ignoredFilesRegex: String = "",
  excluded: Seq[java.nio.file.Path] = Nil,
  pathEnvironment: String = ExecutableLookup.currentPath(),
  windows: Boolean = scala.util.Properties.isWin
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
    * file name holding a character `cmd` interprets. The bare name `php` is resolved by absolute
    * path by [[ExternalCommand.runProgram]] before anything is started; a phpastgen is resolved
    * here, the same way as for the probe and the batch run (see [[directLaunch]]).
    */
  private[parser] def phpParseCommand(filename: String): Option[Seq[String]] =
    val phpParserCommands = Seq("--with-recovery", "--resolve-names", "-P", "--json-dump")
    perFileHead.toOption.flatMap { head =>
        if isCmdHead(head) && filename.exists(PhpParser.CmdMetaChars.contains) then None
        else Some(head ++ phpParserCommands :+ filename)
    }

  /** How the per-file parser is started, or why it cannot be. */
  private lazy val perFileHead: Either[String, Seq[String]] =
      directLaunch(phpParserPath)
          .getOrElse(Right(Seq("php", "--php-ini", phpIniPath, phpParserPath)))

  /** How to start `path` when it is a phpastgen or a JavaScript file, or `None` when it is a PHP
    * script, which only `php` can run. `Left` says why it cannot be started.
    *
    * The rule, by what the file is:
    *
    *   - the bare name `phpastgen` (or `phpastgen.exe`) is looked up in the absolute `PATH`
    *     directories and started as [[JavaScriptTool.command]] says;
    *   - a `.js`, `.mjs` or `.cjs` file, or a `phpastgen` link to one, runs under `node`, else
    *     `bun`;
    *   - a file named `phpastgen` or `phpastgen.exe` is started as a program when it is a native
    *     executable (ELF, Mach-O or PE magic bytes), or a text file with neither a PHP shebang nor
    *     a leading `<?php`. Links are not followed for this, as a standalone executable with
    *     several commands reads the name it was started under;
    *   - on Windows a `phpastgen.cmd` or `phpastgen.bat` shim runs the package's `phpastgen.js`
    *     under `node` or `bun` when it sits beside it, else through `cmd.exe`;
    *   - anything else, `php-parse` included, is a PHP script.
    *
    * Nothing inside the scanned project is started.
    */
  private def directLaunch(path: String): Option[Either[String, Seq[String]]] =
      if PhpParser.isBarePhpastgen(path, windows) then Some(barePhpastgen)
      else if JavaScriptTool.isScriptName(path) then Some(scriptLaunch(path))
      else if !PhpParser.isPhpastgenName(path, windows) then None
      else
        val file = Paths.get(path).toAbsolutePath.normalize
        val real = Try(file.toRealPath()).getOrElse(file)
        if JavaScriptTool.isScriptName(real.toString) then Some(scriptLaunch(real.toString))
        else if windows && ExecutableLookup.isBatchFile(file) then
          Some(shimLaunch(file.toString))
        else if PhpParser.isPhpScript(file) then None
        else Some(toolCommand(file.toString))

  private def toolCommand(program: String): Either[String, Seq[String]] =
      JavaScriptTool.command(program, Nil, excluded, pathEnvironment, windows)

  private def scriptLaunch(script: String): Either[String, Seq[String]] =
      JavaScriptTool.runScript(Paths.get(script), Nil, excluded, pathEnvironment, windows)

  /** A Windows shim: the package's own script under `node` or `bun` when it is beside the shim,
    * which keeps `cmd.exe` out of the batch run, else the shim through the absolute `cmd.exe`.
    */
  private def shimLaunch(shim: String): Either[String, Seq[String]] =
      JavaScriptTool.packageScript(Paths.get(shim)) match
        case Some(script) => scriptLaunch(script.toString)
        case None         => toolCommand(shim)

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
    * The batch generator is `phpastgen` — the JavaScript CLI shipped by @appthreat/atom-parsetools,
    * or a standalone executable of it — which is a different program from the per-file `php-parse`
    * the parser path may name: a configured php-parse is the LEGACY per-file parser and knows
    * neither `--parser-info` nor `-i/-o`, so probing it can only fail and, worse, leaves the
    * frontend grinding through one interpreter spawn per file (hours for a vendored PHP project on
    * Windows). Resolution order:
    *
    *   - first, the `PHP_ASTGEN_BIN` environment variable naming an existing generator (cdxgen
    *     forwards the installed `phpastgen.js`), launched as [[generatorInvocation]] says;
    *   - then a phpParserPath that already names phpastgen or a JavaScript file (see
    *     [[directLaunch]]), so that the probe, the batch run and the per-file runs start the same
    *     program;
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
    * appends `.exe` only, while the npm bin shims are `.cmd`), so the generator is resolved once
    * from the absolute `PATH` directories. A `.exe` is started directly; a shim is handled as
    * [[directLaunch]] says. When nothing is found the probe reports no batch generator, and the
    * per-file path fails with a message naming the miss.
    */
  private lazy val batchCommandPrefix: Option[Seq[String]] =
      batchGeneratorOverride
          .orElse(Option(System.getenv(PhpParser.BatchGeneratorEnvVar)))
          .filter(path => PhpParser.isBarePhpastgen(path, windows) || File(path).exists())
          .flatMap(generatorInvocation)
          .orElse(
            directLaunch(phpParserPath) match
              case Some(launch) => launch.toOption
              case None         => phpInvocation(Seq("--php-ini", phpIniPath, phpParserPath))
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

  /** How to launch a generator named by `PHP_ASTGEN_BIN`, every program absolute: as
    * [[directLaunch]] says for a phpastgen or a JavaScript file, and anything else as the program
    * it is (a Windows `.cmd` or `.bat` shim through the absolute `cmd.exe`, as `CreateProcess` runs
    * neither by itself). `None` when it cannot be started or lies inside the scanned project.
    */
  private def generatorInvocation(path: String): Option[Seq[String]] =
      directLaunch(path)
          .getOrElse(toolCommand(File(path).canonicalPath))
          .toOption

  /** The absolute `php` interpreter with `args`, or `None` when none is installed outside the
    * scanned project.
    */
  private def phpInvocation(args: Seq[String]): Option[Seq[String]] =
      ExecutableLookup.find("php", excluded).map(php => php.toString +: args)

  /** The bare name `phpastgen`, resolved once. On Windows with Node installed, a shim still runs
    * the package's own script under `node` when it sits beside it. `Left` when no generator is
    * found outside the scanned project; the batch probe then reports no generator and the per-file
    * path reports the miss for every file it is asked to parse.
    */
  private lazy val barePhpastgen: Either[String, Seq[String]] =
    val launch =
        ExecutableLookup.find("phpastgen", excluded, pathEnvironment, windows) match
          case Some(shim) if windows && ExecutableLookup.isBatchFile(shim) =>
              shimLaunch(shim.toString)
          case _ => toolCommand("phpastgen")
    launch.left.foreach(reason => logger.debug(reason))
    launch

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
      if runBatch(inputDir, outputDir) then
        PhpParser.astDocumentsIn(File(outputDir))
            .flatMap(decodeOrSkip(_, File(inputDir).canonicalPath))
      else Seq.empty

  /** Runs the generator as [[parseDirectory]] does and leaves its documents to be decoded one by
    * one. `None` when the batch command could not be run.
    */
  def generateDirectory(inputDir: String, outputDir: String): Option[BatchOutput] =
      Option.when(runBatch(inputDir, outputDir)) {
          val inDir = File(inputDir).canonicalPath
          new BatchOutput(inDir, File(File(outputDir).canonicalPath), decodeOrSkip(_, inDir))
      }

  private def runBatch(inputDir: String, outputDir: String): Boolean =
    val inDir  = File(inputDir).canonicalPath
    val outDir = File(outputDir)
    outDir.createDirectoryIfNotExists(createParents = true)
    val outDirPath = outDir.canonicalPath

    batchCommand(inDir, outDirPath).exists { command =>
        ExternalCommand.runWithResult(command, inDir).toTry match
          case Success(_) => true
          case Failure(exception) =>
              logger.debug(
                s"Batch generation failed for input '$inDir' -> '$outDirPath': ${exception.getMessage}"
              )
              false
    }

  /** Decodes one document; one that cannot be read costs only its own file. */
  private def decodeOrSkip(astFile: File, inputDir: String): Option[BatchParsedFile] =
      decodeAstFile(astFile, inputDir) match
        case Right(parsed) => Some(parsed)
        case Left(reason)  =>
            // At debug like every lost-file message: the per-file fallback may still parse the
            // file, so this is not something a default run should be told about loudly.
            logger.debug(s"Skipping AST file '${astFile.canonicalPath}': $reason")
            None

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
              perFileHead.left.getOrElse("the path holds characters cmd would interpret")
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
    *   the individual PHP files to parse; used to drive the per-file fallback and to key results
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

  /** The AST documents a batch run wrote. `*.jsonl` files are side-records and no ASTs. */
  private[parser] def astDocumentsIn(outputDir: File): List[File] =
      if !outputDir.exists then Nil
      else
        outputDir.listRecursively.filter(f => f.isRegularFile && f.extension.contains(".json"))
            .toList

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
    * the default. A generator older than `--include-vendor` ignores the flag; the files it skips,
    * like those under a name it does not take for PHP, are then parsed one by one, so the result is
    * the same, only slower.
    */
  val CompleteTreeArgs: Seq[String] = completeTreeArgs(None)

  /** [[CompleteTreeArgs]] with the files the frontend ignores left out. */
  def completeTreeArgs(excludeRegex: Option[String]): Seq[String] =
      Seq("--include-vendor", "--exclude", excludeRegex.getOrElse("\\b\\B"))

  /** Characters `cmd.exe` interprets on a command line. */
  private[parser] val CmdMetaChars: Set[Char] =
      Set('&', '|', '<', '>', '^', '%', '!', '"', '(', ')')

  private val PhpastgenNames = Set("phpastgen", "phpastgen.exe")

  /** Whether `path` is the name `phpastgen` with no directory, to be looked up on `PATH`. */
  private def isBarePhpastgen(path: String, windows: Boolean): Boolean =
      PhpastgenNames.contains(if windows then path.toLowerCase else path)

  /** Whether the file at `path` is called phpastgen: the executable, or a Windows shim of it. */
  private def isPhpastgenName(path: String, windows: Boolean): Boolean =
    val fileName = new java.io.File(path).getName
    val name     = if windows then fileName.toLowerCase else fileName
    PhpastgenNames.contains(name) ||
    (windows && (name == "phpastgen.cmd" || name == "phpastgen.bat"))

  /** The first four bytes of an ELF, a Mach-O (thin or universal) or a PE executable. */
  private def isNativeExecutable(head: Array[Byte]): Boolean =
    val magic = head.take(4).map(b => f"${b & 0xff}%02x").mkString
    magic.startsWith("4d5a") || Set(
      "7f454c46",
      "feedface",
      "feedfacf",
      "cefaedfe",
      "cffaedfe",
      "cafebabe",
      "cafebabf"
    ).contains(magic)

  /** Whether the file called phpastgen at `file` is a PHP script: not a native executable, and
    * either its shebang names `php` or, with no shebang, it opens with `<?php`. A file that cannot
    * be read is left to `php`, which reports it.
    */
  private def isPhpScript(file: java.nio.file.Path): Boolean =
      Using(Files.newInputStream(file))(_.readNBytes(256)).toOption.forall { head =>
          !isNativeExecutable(head) && {
              val text = new String(head, StandardCharsets.ISO_8859_1)
              if text.startsWith("#!") then text.takeWhile(_ != '\n').contains("php")
              else text.stripPrefix("\u00ef\u00bb\u00bf").stripLeading.startsWith("<?php")
          }
      }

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

    val windows = scala.util.Properties.isWin
    // A bare `phpastgen` is a name to look up on PATH, not a file in the working directory, and a
    // phpastgen given by path keeps that name: a link to it is not followed (see directLaunch).
    if isBarePhpastgen(pathString, windows) then Some(pathString)
    else
      File(pathString) match
        case file if file.exists() && file.isRegularFile(using File.LinkOptions.follow) =>
            if isPhpastgenName(pathString, windows) then
              Some(file.path.toAbsolutePath.normalize.toString)
            else Some(file.canonicalPath)
        case _ => Some(defaultValue)
  end configOverrideOrDefaultPath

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
    ignoredFilesRegex: String = "",
    excluded: Seq[java.nio.file.Path] = Nil,
    pathEnvironment: String = ExecutableLookup.currentPath(),
    windows: Boolean = scala.util.Properties.isWin
  ): PhpParser =
      new PhpParser(
        phpParserPath,
        phpIniPath,
        batchGeneratorOverride,
        ignoredFilesRegex,
        excluded,
        pathEnvironment,
        windows
      )
end PhpParser
