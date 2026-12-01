package io.appthreat.ruby2atom.parser

import better.files.File
import io.appthreat.ruby2atom.Config
import io.appthreat.x2cpg.SourceFiles
import io.appthreat.x2cpg.astgen.AstGenRunner.{
    AstGenProgramMetaData,
    AstGenRunnerResult,
    DefaultAstGenRunnerResult
}
import io.appthreat.x2cpg.astgen.AstGenRunnerBase
import io.appthreat.x2cpg.parse.ParseReporter
import io.appthreat.x2cpg.passes.frontend.{CacheControl, CpgCacheStore, ExternalParseCache}
import io.appthreat.x2cpg.passes.frontend.AstCacheStore.resolveCacheDir
import io.appthreat.x2cpg.utils.{Environment, ExternalCommand, FileUtil}
import org.slf4j.LoggerFactory

import java.io.File.separator
import java.io.{ByteArrayOutputStream, InputStream, PrintStream}
import java.nio.file.{Files, LinkOption, Path, Paths, StandardCopyOption}
import java.util
import java.util.jar.JarFile
import scala.collection.mutable
import scala.jdk.CollectionConverters.*
import scala.util.{Failure, Success, Try, Using}

object RubyAstGenRunner:

  /** Default generator binary, resolved through `PATH`. */
  val DefaultProgram: String = "rbastgen"

  /** System property and environment variable that override the generator binary. */
  val ProgramProperty: String = "rbastgen.path"
  val ProgramEnvVar: String   = "RBASTGEN_PATH"

  /** Side-record names the generator (ruby_ast_gen 2.x) writes inside the output directory. Both
    * are `.jsonl` on purpose: `collectResult` feeds every `*.json` file to the AST reader, so a
    * side-record must never carry that suffix.
    */
  val ManifestFilename: String    = "ruby_ast_gen_manifest.jsonl"
  val DiagnosticsFilename: String = "ruby_ast_gen_diagnostics.jsonl"

  /** The generator's own accounting, read from its manifest side-record. */
  final case class RunManifestCounts(filesParsed: Int, filesFailed: Int, input: String)

  /** Reads the run manifest the 2.x generator leaves in the output directory. A 1.x generator
    * writes none, and a malformed record must not fail a finished run, so any reading problem
    * degrades to `None`.
    */
  def readRunManifest(out: File): Option[RunManifestCounts] =
      Try {
          val manifestPath = out.path.resolve(ManifestFilename)
          if !Files.exists(manifestPath) then None
          else
            val json = ujson.read(Files.readString(manifestPath))
            Some(
              RunManifestCounts(
                filesParsed = json("files_parsed").num.toInt,
                filesFailed = json("files_failed").num.toInt,
                input = json("input").str
              )
            )
      }.toOption.flatten

  /** Number of parse-error records in the diagnostics side-record, when the generator wrote one.
    */
  def diagnosticsRecordCount(out: File): Option[Int] =
      Try {
          val diagnosticsPath = out.path.resolve(DiagnosticsFilename)
          if Files.exists(diagnosticsPath) then
            Some(Files.readAllLines(diagnosticsPath).asScala.size)
          else None
      }.toOption.flatten

  /** The output files that count as AST JSONs. Deliberately `.json` only: the generator
    * (ruby_ast_gen 2.x) also writes `.jsonl` side-records into this directory, and feeding those to
    * the AST reader (which requires a top-level `file_path` and re-reads the source) would throw,
    * get swallowed downstream, and silently miscount the run.
    */
  def astFilesIn(out: File, config: Config): List[String] =
      SourceFiles.determine(
        out.pathAsString,
        Set(".json"),
        ignoredDefaultRegex = Option(config.defaultIgnoredFilesRegex),
        ignoredFilesRegex = Option(config.ignoredFilesRegex),
        ignoredFilesPath = Option(config.ignoredFiles)
      )

  /** Chooses the generator binary. A custom build is selected without touching `PATH`, which is
    * what makes it usable when ruby2atom runs inside another process (e.g. atom): the property can
    * be set with `-Drbastgen.path=...` or `System.setProperty`, the environment variable by the
    * caller's shell. Blank values are ignored so that `RBASTGEN_PATH=` behaves like unset.
    */
  /** The generator's arguments for the project at `in`, written to `out`: each one reaches it as it
    * is, as no shell runs it, so the exclusion pattern needs no quoting.
    */
  def generatorArgs(in: String, out: String, exclude: String): Seq[String] =
      Seq("-i", in, "-o", out) ++ (if exclude.isEmpty then Nil else Seq("-e", exclude))

  /** The exclude pattern as Java reads it, or nothing for an empty pattern or one Java cannot
    * compile. Ruby's `^` and `$` always match at line boundaries, so the pattern is compiled in
    * multiline mode.
    */
  def excludePattern(exclude: String): Option[java.util.regex.Pattern] =
      if exclude.isEmpty then None
      else
        Try(java.util.regex.Pattern.compile(exclude, java.util.regex.Pattern.MULTILINE)).toOption

  def resolveProgram(
    property: Option[String] = Option(System.getProperty(ProgramProperty)),
    environment: Option[String] = sys.env.get(ProgramEnvVar)
  ): String =
      property.orElse(environment).map(_.trim).filter(_.nonEmpty).getOrElse(DefaultProgram)
end RubyAstGenRunner

class RubyAstGenRunner(config: Config) extends AstGenRunnerBase(config):

  private val logger = LoggerFactory.getLogger(getClass)

  private def rbastgen: String = RubyAstGenRunner.resolveProgram()

  override def fileFilter(file: String, out: File): Boolean =
      file.stripSuffix(".json").replace(out.pathAsString, config.inputPath) match
        case filePath if isIgnoredByUserConfig(filePath)   => false
        case filePath if isIgnoredByDefaultRegex(filePath) => false
        case _                                             => true

  private def isIgnoredByDefaultRegex(filePath: String): Boolean =
      config.defaultIgnoredFilesRegex.exists(_.matches(filePath))

  override def runAstGenNative(in: String, out: File, exclude: String, include: String)(implicit
    metaData: AstGenProgramMetaData
  ): AstGenRunnerResult =
      ExternalCommand.runProgram(
        rbastgen,
        RubyAstGenRunner.generatorArgs(in, out.pathAsString, exclude),
        in,
        separateStdErr = true,
        excluded = Seq(Paths.get(in))
      ) match
        case Success(result) =>
            val collected = collectResult(out)
            logRunSummary(out)
            collected
        case Failure(f) =>
            logger.debug(s"rbastgen did not run: ${f.getMessage}")
            DefaultAstGenRunnerResult()

  /** Surfaces the generator's own accounting once per run, from the manifest it writes
    * (ruby_ast_gen 2.x). A generator that parses nothing still exits 0, so "0 parsed" is the only
    * symptom of a silently empty atom - hence the warn with the input path. Parse errors from the
    * diagnostics side-record are surfaced at debug level; neither record is fatal and a missing one
    * (older generator, or a malformed write) is tolerated silently.
    */
  private def logRunSummary(out: File): Unit =
      RubyAstGenRunner.readRunManifest(out) match
        case Some(counts) =>
            logger.info(
              s"rbastgen parsed ${counts.filesParsed} file(s), ${counts.filesFailed} failed to parse"
            )
            if counts.filesParsed == 0 then
              logger.warn(
                s"rbastgen parsed no Ruby files for input '${counts.input}'; the CPG will be empty"
              )
            RubyAstGenRunner.diagnosticsRecordCount(out).foreach { records =>
                logger.debug(
                  s"rbastgen reported $records parse error(s) in " +
                      out.path.resolve(RubyAstGenRunner.DiagnosticsFilename)
                )
            }
        case None => // a 1.x generator (no manifest), or a record that did not parse
  end logRunSummary

  private def isUnderNestedCacheDir(filePath: String, out: File, cacheDir: Option[Path]): Boolean =
      cacheDir.exists { cache =>
        val normCache = cache.toAbsolutePath.normalize
        val normOut   = out.path.toAbsolutePath.normalize
        if normOut.startsWith(normCache) then false
        else
          val normFile = Paths.get(filePath).toAbsolutePath.normalize
          normFile.startsWith(normCache) || (
            Files.exists(normCache, LinkOption.NOFOLLOW_LINKS) &&
                Try(normFile.toRealPath().startsWith(normCache.toRealPath())).getOrElse(false)
          )
      }

  /** Collect the parsed JSON files produced (or restored from cache) under `out`. */
  private def collectResult(out: File): AstGenRunnerResult =
    val cacheDirPath =
        Option(resolveCacheDir(config.inputPath, "")).filter(_.nonEmpty).map(Paths.get(_))
    DefaultAstGenRunnerResult(
      filterFiles(RubyAstGenRunner.astFilesIn(out, config), out)
          .filterNot(isUnderNestedCacheDir(_, out, cacheDirPath)),
      List.empty
    )

  /** Best-effort rbastgen version, folded into the cache fingerprint so a parser upgrade
    * invalidates cached output. Falls back to "unknown" if the version cannot be determined.
    */
  private lazy val astGenVersion: String =
      ExternalCommand
          .runProgram(
            rbastgen,
            Seq("--version"),
            config.inputPath,
            excluded = Seq(Paths.get(config.inputPath))
          )
          .toOption
          .flatMap(_.headOption)
          .map(_.trim)
          .getOrElse("unknown")

  /** Identity of everything (besides the sources) that affects rbastgen's output, over the input
    * tree as rbastgen sees it.
    *
    * Version control metadata is never read, so it is left out, and so is every file the exclude
    * pattern covers: rbastgen (ruby_ast_gen) parses each Ruby file on its own, with no lookup into
    * other files, and tests a file's path against the pattern before it opens the file, so an
    * excluded file cannot change what it writes. The pattern itself is part of the key. It is
    * matched against the path relative to the input with `/` separators, as rbastgen matches it,
    * and a pattern Java cannot compile leaves nothing out, which only costs time.
    */
  private[ruby2atom] def astGenFingerprint(excludeRegex: String): String =
    val input   = Paths.get(config.inputPath)
    val pattern = RubyAstGenRunner.excludePattern(excludeRegex)
    CpgCacheStore.projectFingerprint(
      config.inputPath,
      Seq(s"rbastgen-version=$astGenVersion", s"exclude=$excludeRegex"),
      skipPath = path =>
          pattern.exists(
            _.matcher(input.relativize(path).toString.replace('\\', '/')).find()
          )
    )

  override def execute(out: File): AstGenRunnerResult =
    implicit val metaData: AstGenProgramMetaData = config.astGenMetaData
    val combineIgnoreRegex =
        if config.ignoredFilesRegex.toString().isEmpty && config.defaultIgnoredFilesRegex.toString.nonEmpty
        then
          config.defaultIgnoredFilesRegex.mkString("|")
        else if config.ignoredFilesRegex.toString().nonEmpty && config.defaultIgnoredFilesRegex
              .toString.isEmpty
        then
          config.ignoredFilesRegex.toString()
        else if config.ignoredFilesRegex.toString().nonEmpty && config.defaultIgnoredFilesRegex
              .toString().nonEmpty
        then
          s"((${config.ignoredFilesRegex.toString()})|(${config.defaultIgnoredFilesRegex.mkString("|")}))"
        else
          ""

    // Cache the (expensive) rbastgen output keyed by a cheap project fingerprint. With the cache
    // off nothing is restored or stored, so neither the fingerprint walk nor the `rbastgen
    // --version` call it needs is worth running. A run that collects the parse report does not
    // restore, but it still stores, so its key is computed: the entry it writes serves the next
    // run that does not report.
    val cache =
        new ExternalParseCache(
          resolveCacheDir(config.inputPath, ""),
          CacheControl.Astgen,
          cacheDirAnchor = Some(config.inputPath)
        )
    val result =
        if !cache.isUsable then runAstGenNative(config.inputPath, out, combineIgnoreRegex, "")
        else
          val fp = astGenFingerprint(combineIgnoreRegex)
          if cache.restore(fp, out.path) then
            collectResult(out)
          else
            val res = runAstGenNative(config.inputPath, out, combineIgnoreRegex, "")
            if res.parsedFiles.nonEmpty then cache.store(fp, out.path)
            res
    recordGeneratorFailures(out)
    result
  end execute

  /** Records, in the parse reporter, every file the generator itself failed to parse, from its
    * diagnostics side-record (chen#255). Read on cached runs too, since the side-record is stored
    * with the rest of the output: a file the generator fails produces no JSON at all, so no other
    * hook can ever see it.
    */
  private def recordGeneratorFailures(out: File): Unit =
    if !ParseReporter.isEnabled then return
    Try {
        val diagnostics = out.path.resolve(RubyAstGenRunner.DiagnosticsFilename)
        if Files.exists(diagnostics) then
          Files.readAllLines(diagnostics).asScala.foreach { line =>
              Try(ujson.read(line).obj).toOption.foreach { record =>
                  for
                    rel <- record.get("rel_file_path").flatMap(_.strOpt)
                    err <- record.get("parse_error")
                    msg <- err.obj.get("message").flatMap(_.strOpt)
                  do
                    ParseReporter.record(
                      ParseReporter.Frontend.Ruby,
                      rel,
                      ParseReporter.Outcome.Unparsed,
                      ParseReporter.Stage.Parse,
                      msg
                    )
              }
          }
    }
  end recordGeneratorFailures

  private sealed trait ExecutionEnvironment extends AutoCloseable:
    def path: Path

    def close(): Unit = {}

  /** The generator's output directory of this run. Removed at the end without following symbolic
    * links, so a link planted inside it goes as a link and its target is left alone.
    */
  private case class TempDir(path: Path) extends ExecutionEnvironment:

    override def close(): Unit =
        FileUtil.delete(path, swallowIoExceptions = true)

  private case class LocalDir(path: Path) extends ExecutionEnvironment
end RubyAstGenRunner
