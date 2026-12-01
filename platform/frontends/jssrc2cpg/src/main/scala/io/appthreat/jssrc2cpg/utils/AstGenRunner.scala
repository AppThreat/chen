package io.appthreat.jssrc2cpg.utils

import better.files.File
import io.appthreat.x2cpg.SourceFiles
import io.appthreat.x2cpg.parse.ParseReporter
import io.appthreat.x2cpg.passes.frontend.{CacheControl, CpgCacheStore, ExternalParseCache}
import io.appthreat.x2cpg.passes.frontend.AstCacheStore.resolveCacheDir
import io.appthreat.x2cpg.utils.{Environment, ExternalCommand}
import io.shiftleft.utils.IOUtils
import com.typesafe.config.ConfigFactory
import io.appthreat.jssrc2cpg.Config
import org.slf4j.LoggerFactory
import versionsort.VersionHelper

import java.nio.file.{Files, LinkOption, Path, Paths}
import scala.collection.mutable
import scala.util.Failure
import scala.util.Success
import scala.util.matching.Regex
import scala.util.Try

object AstGenRunner:

  private val TypeDefinitionFileExtensions = List(".t.ts", ".d.ts")

  private val IgnoredTestsRegex: Seq[Regex] =
      List(
        ".*cypress\\.json".r,
        ".*test.*\\.json".r
      )

  private val IgnoredFilesRegex: Seq[Regex] = List(
    ".*\\.types\\.js".r,
    ".*\\.devcontainer\\.json".r,
    ".*i18n.*\\.json".r
  )

  case class AstGenRunnerResult(
    parsedFiles: List[(String, String)] = List.empty,
    /** Which engine wrote the type maps, from the types record of astgen_manifest.jsonl in the
      * astgen output; None when astgen wrote no record (atom-parsetools 1.x, or a user-supplied
      * output directory without one).
      */
    typeMapEngine: Option[String] = None,
    /** The directory astgen wrote to, so a file whose JSON cannot even be read can still be named
      * by its source path rather than by a temporary JSON path.
      */
    astGenOutDir: String = ""
  )

  /** The manifest astgen appends its types record to. The name ends in .jsonl because every *.json
    * under the astgen output is read as an AST.
    */
  private val ManifestName = "astgen_manifest.jsonl"

  private val KnownEngines = Set("native", "ts6")

  /** The engine of the last types record in the manifest, or None. The file is one JSON object per
    * line; lines that do not parse are skipped, and a record without a known engine is not ours.
    */
  private[jssrc2cpg] def typeMapEngineOf(manifest: File): Option[String] =
      if manifest.isRegularFile then
        manifest.contentAsString.linesIterator
            .map(_.trim)
            .filter(_.nonEmpty)
            .flatMap(line =>
                Try(ujson.read(line).obj)
                    .toOption
                    .flatMap(obj =>
                        for
                          kind   <- obj.get("kind") if kind.str == "types"
                          engine <- obj.get("engine") if KnownEngines.contains(engine.str)
                        yield engine.str
                    )
            )
            .toVector
            .lastOption
      else None

  /** The `file_error` records of the manifest, one per file astgen could not parse, each with
    * astgen's own reason. Written only on runs with types on (the default).
    */
  private[jssrc2cpg] def fileErrorsOf(manifest: File): List[(String, String)] =
      if manifest.isRegularFile then
        manifest.contentAsString.linesIterator
            .map(_.trim)
            .filter(_.nonEmpty)
            .flatMap(line =>
                Try(ujson.read(line).obj).toOption.flatMap(obj =>
                    for
                      kind <- obj.get("kind") if kind.str == "file_error"
                      file <- obj.get("file")
                      why  <- obj.get("reason")
                    yield (file.str, why.str)
                )
            )
            .toList
      else Nil

  /** The astgen command to run. "astgen" unless a test setting names another one, which is how the
    * suite runs against a chosen astgen (the 1.x release from npm, or a worktree build) instead of
    * whatever is on PATH.
    */
  private[utils] def astGenCommand: String =
      // a blank setting counts as unset, so a blank property does not hide the environment variable
      sys.props
          .get("jssrc2cpg.test.astgenCmd")
          .map(_.trim)
          .filter(_.nonEmpty)
          .orElse(sys.env.get("JSSRC2CPG_TEST_ASTGEN_CMD").map(_.trim).filter(_.nonEmpty))
          .getOrElse("astgen")

  /** [[astGenCommand]] split at whitespace into the program and the arguments that come before
    * astgen's own (`node /path/to/astgen.js`). No shell reads it, so a path in it cannot hold
    * spaces.
    */
  private[utils] def astGenProgram: (String, Seq[String]) =
    val words = astGenCommand.split("\\s+").toSeq.filter(_.nonEmpty)
    (words.headOption.getOrElse("astgen"), words.drop(1))
end AstGenRunner

class AstGenRunner(config: Config):

  import AstGenRunner.*

  private val executableArgs = if !config.tsTypes then Seq("--no-tsTypes") else Nil
  private val typeArgs       = if config.flow then "flow" else "ts"

  /** The environment astgen is started with, beyond the JVM's own: ASTGEN_TYPES when the
    * configuration names a type map engine. Without it astgen keeps whatever the environment says,
    * so a default run is unchanged.
    */
  private[utils] def astGenEnv: Map[String, String] =
      config.astGenTypes.map(t => Map("ASTGEN_TYPES" -> t)).getOrElse(Map.empty)
  private def isIgnoredByUserConfig(filePath: String): Boolean =
    lazy val isInIgnoredFiles = config.ignoredFiles.exists {
        case ignorePath if File(ignorePath).isDirectory => filePath.startsWith(ignorePath)
        case ignorePath                                 => filePath == ignorePath
    }
    lazy val isInIgnoredFileRegex = config.ignoredFilesRegex.matches(filePath)
    if isInIgnoredFiles || isInIgnoredFileRegex then
      true
    else
      false

  private def isIgnoredByDefault(filePath: String): Boolean =
    lazy val isIgnored     = IgnoredFilesRegex.exists(_.matches(filePath))
    lazy val isIgnoredTest = IgnoredTestsRegex.exists(_.matches(filePath))
    if isIgnored || isIgnoredTest then
      true
    else
      false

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

  private def filterFiles(
    files: List[String],
    out: File,
    cacheDir: Option[Path] = None
  ): List[String] =
      files.filter { file =>
          if isUnderNestedCacheDir(file, out, cacheDir) then false
          else
            file.stripSuffix(".json").replace(out.pathAsString, config.inputPath) match
              case filePath if TypeDefinitionFileExtensions.exists(filePath.endsWith) => false
              case filePath if isIgnoredByUserConfig(filePath)                        => false
              case filePath if isTranspiledCopy(filePath)                             => false
              case _                                                                  => true
      }

  /** A `dist/` directory next to a `src/` sibling is the transpiled copy of that source: it
    * declares every class a second time, which makes a recovered `Type:method` callee name match
    * both the copy and the original, and no unique method can be picked. The copy is dropped here,
    * where the files are chosen - flows are not deduplicated after the fact. A `dist/` without a
    * `src/` sibling stays: it can be the only code a package ships.
    */
  private def isTranspiledCopy(filePath: String): Boolean =
    // Only directories inside the project count: a project checked out under some `dist/` stays
    val root     = Paths.get(config.inputPath).toAbsolutePath.normalize
    val relative = root.relativize(Paths.get(filePath).toAbsolutePath.normalize)
    val dirs     = (0 until relative.getNameCount - 1).map(relative.getName(_).toString)
    dirs.indices.exists(i =>
        dirs(i) == "dist" && dirs.take(i).foldLeft(root)(_.resolve(_)).resolve("src").toFile.isDirectory
    )

  /** Changes the file-extension by renaming this file; if file does not have an extension, it adds
    * the extension. If file does not exist (or is a directory) no change is done and the current
    * file is returned.
    */
  private def changeExtensionTo(file: File, extension: String): File =
    val newName =
        s"${file.nameWithoutExtension(includeAll = false)}.${extension.stripPrefix(".")}"
    if file.isRegularFile then file.renameTo(newName)
    else if file.notExists then File(newName)
    else file

  private def vueFiles(in: File, out: File): Try[Seq[String]] =
    val files = SourceFiles.determine(in.pathAsString, Set(".vue"))
    if files.nonEmpty then runAstGen(in, astGenArgs("vue", out))
    else Success(Seq.empty)

  private def jsFiles(in: File, out: File): Try[Seq[String]] =
      runAstGen(in, astGenArgs(typeArgs, out))

  /** astgen's arguments for sources of `kind` written to `out`, one per element. */
  private[utils] def astGenArgs(kind: String, out: File): Seq[String] =
      executableArgs ++ Seq("-t", kind, "-o", out.pathAsString)

  /** Runs astgen (`command`, by default [[astGenProgram]]) with `args` in `in`, with no shell. */
  private[utils] def runAstGen(
    in: File,
    args: Seq[String],
    command: (String, Seq[String]) = astGenProgram
  ): Try[Seq[String]] =
    val (program, prefix) = command
    ExternalCommand.runProgram(
      program,
      prefix ++ args,
      in.toString(),
      astGenEnv,
      excluded = Seq(Paths.get(config.inputPath))
    )

  private[utils] def runAstGenNative(in: File, out: File): Try[Seq[String]] =
      for
        jsResult  <- jsFiles(in, out)
        vueResult <- vueFiles(in, out)
      yield jsResult ++ vueResult

  /** Best-effort astgen version, folded into the cache fingerprint so an astgen upgrade invalidates
    * cached output. Falls back to "unknown" if the version cannot be determined. Only read when a
    * fingerprint is needed, which is only when the parse cache is in use.
    */
  private lazy val astGenVersion: String =
      ExternalCommand
          .runProgram(
            astGenProgram._1,
            astGenProgram._2 :+ "--version",
            config.inputPath,
            excluded = Seq(Paths.get(config.inputPath))
          )
          .toOption
          .flatMap(_.headOption)
          .map(_.trim)
          .getOrElse("unknown")

  /** What, besides the sources, decides astgen's output: a change in any of these must not restore
    * a cached parse. A type map written by the native binary differs from one written by TypeScript
    * 6. The other `ASTGEN_*` variables astgen inherits (its ignore lists, the switches that bring
    * test files, minified files and node_modules bundles in) change which files it parses.
    */
  private[utils] def astGenFingerprintInputs: Seq[String] =
      Seq(
        s"astgen-version=$astGenVersion",
        s"tsTypes=${config.tsTypes}",
        s"flow=${config.flow}",
        s"astgen-types=${config.effectiveAstGenTypes()}"
      ) ++ inheritedAstGenSettings

  private def inheritedAstGenSettings: Seq[String] =
      sys.env.toSeq
          .filter((name, _) => name.startsWith("ASTGEN_") && name != "ASTGEN_TYPES")
          .sortBy(_._1)
          .map((name, value) => s"$name=$value")

  /** True when astgen reads the files under node_modules as sources (it parses their bundles when
    * asked to, or when its ignore list leaves node_modules out), so their content decides its
    * output and a size and time are not enough to describe them.
    */
  private def nodeModulesAreSources: Boolean =
      sys.env.get("ASTGEN_INCLUDE_NODE_MODULES_BUNDLES").contains("true") ||
          sys.env.get("ASTGEN_IGNORE_DIRS").exists(dirs =>
              dirs.nonEmpty && !dirs.toLowerCase.contains("node_modules")
          )

  /** Identity of everything (besides the sources) that affects astgen's output, over the input tree
    * as astgen sees it:
    *
    * Version control metadata is never read, so it is left out. Files under `node_modules` are
    * described by path, size and modification time and not read: astgen resolves types through
    * them, so a different package version must change the key, and it does, because npm writes the
    * files with the install time and pnpm links them from a store path that holds the version. A
    * reinstall of the very same versions changes the key too, which is a cache miss and never a
    * stale hit.
    *
    * Files the configuration ignores (`CHEN_JS_IGNORE_DIRS` and the like arrive as
    * `ignoredFilesRegex`) are also described by metadata only and not left out. chen applies that
    * ignore list after astgen has run, to the files astgen wrote, and astgen itself knows nothing
    * of it: a TypeScript program takes in every file a tsconfig lists and every file an import
    * reaches, ignored by chen or not, so an ignored file can change the type maps of one that is
    * kept. A size and a time are enough to notice an edit, and an ignored build output directory
    * can be large.
    */
  private[utils] def astGenFingerprint: String =
      CpgCacheStore.projectFingerprint(
        config.inputPath,
        astGenFingerprintInputs,
        metadataOnlyDirNames = if nodeModulesAreSources then Set.empty else Set("node_modules"),
        metadataOnlyPath = path => isIgnoredByUserConfig(path.toString)
      )

  def execute(out: File): AstGenRunnerResult =
    val in = File(config.inputPath)
    val runResult =
        if config.astGenOutDir.nonEmpty then
          // A user-provided astgen output directory (e.g. CHEN_ASTGEN_OUT) is authoritative: reuse
          // its contents ONLY when it actually contains astgen `.json` output, otherwise run astgen
          // into it (populating it for next time). The shared ExternalParseCache is deliberately
          // bypassed here so that pointing at an empty directory always triggers a real astgen run
          // rather than silently restoring a previously cached parse.
          if out.exists && SourceFiles.determine(out.toString(), Set(".json")).nonEmpty then
            Success(Seq.empty)
          else
            runAstGenNative(in, out)
        else
          val cache =
              new ExternalParseCache(
                resolveCacheDir(config.inputPath, ""),
                CacheControl.Astgen,
                cacheDirAnchor = Some(config.inputPath)
              )
          // With the cache off nothing is restored or stored, so neither the fingerprint walk nor
          // the `astgen --version` call it needs is worth running. A run that collects the parse
          // report does not restore, but it still stores, so its key is computed: the entry it
          // writes serves the next run that does not report.
          if !cache.isUsable then runAstGenNative(in, out)
          else
            val fp = astGenFingerprint
            if cache.restore(fp, out.path) then Success(Seq.empty)
            else
              runAstGenNative(in, out).map { res =>
                cache.store(fp, out.path); res
              }
    val cacheDirPath =
        Option(resolveCacheDir(config.inputPath, "")).filter(_.nonEmpty).map(Paths.get(_))
    def written =
        filterFiles(SourceFiles.determine(out.toString(), Set(".json")), out, cacheDirPath).map((
          in.toString(),
          _
        ))
    // Which engine really ran, read once per astgen run from the manifest astgen wrote (also when
    // the output was restored from the parse cache or reused from a user directory): the
    // configuration only says what was asked for, and astgen may have fallen back.
    val engine = typeMapEngineOf(out / ManifestName)
    runResult match
      case Success(output) =>
          recordGeneratorFailures(out, output)
          AstGenRunnerResult(written, engine, out.toString)
      case Failure(err) =>
          // astgen writes each file's AST as it finishes it, so when it dies part way (out of
          // memory, a crash) the files before are sound. The run is reported, never passed off as
          // a project without sources; on stderr, since atom does not print chen's log.
          val reason = Option(err.getMessage).toSeq.flatMap(_.linesIterator)
              .filterNot(l => l.isBlank || l.trim.matches("\\d+: 0x.*"))
              .takeRight(3)
          val parsed = written
          System.err.println(
            s"astgen failed on $in, so the atom holds only the ${parsed.size} files it finished: ${reason.mkString(" | ")}"
          )
          AstGenRunnerResult(parsed, engine, out.toString)
  end execute

  /** Record every file astgen could not parse (chen#255): a file with no JSON under the output
    * never reaches the AST pass, so its loss is otherwise invisible. Two sources, by preference:
    * the manifest's `file_error` records, which also survive the parse cache and a reused output
    * directory while the printed lines do not, and astgen's own `Failure: <file> <reason>` output
    * lines (stderr is merged into what this runner sees), which is all a run without types on
    * leaves. A vue file astgen fails prints no such line; that gap is on astgen, not hidden here.
    */
  private def recordGeneratorFailures(out: File, astGenOutput: Seq[String]): Unit =
    if !ParseReporter.isEnabled then return
    // keyed by the name the report gives the file: the manifest and the output lines may spell
    // the same path differently (a symlinked temporary directory, a relative input path)
    val reasons  = mutable.LinkedHashMap[String, String]()
    val inputDir = File(config.inputPath)
    def nameOf(file: String): String =
      // astgen names a file relative to the input directory it ran in, or absolutely
      val resolved = if Paths.get(file).isAbsolute then File(file) else inputDir / file
      val path     = Try(resolved.canonicalPath).getOrElse(file)
      ParseReporter.relativeTo(Try(inputDir.canonicalPath).getOrElse(config.inputPath), path)
    fileErrorsOf(out / ManifestName).foreach((file, reason) =>
        reasons.getOrElseUpdate(nameOf(file), reason)
    )
    astGenOutput.foreach { line =>
        if line.startsWith("Failure: ") then
          val rest    = line.stripPrefix("Failure: ").trim
          val file    = rest.takeWhile(ch => !ch.isWhitespace)
          val message = rest.drop(file.length).trim
          if file.nonEmpty then
            reasons.getOrElseUpdate(
              nameOf(file),
              if message.nonEmpty then message else "astgen reported no reason"
            )
    }
    reasons.foreach((file, reason) =>
        ParseReporter.record(
          ParseReporter.Frontend.JsSrc,
          file,
          ParseReporter.Outcome.Unparsed,
          ParseReporter.Stage.Parse,
          reason
        )
    )
  end recordGeneratorFailures
end AstGenRunner
