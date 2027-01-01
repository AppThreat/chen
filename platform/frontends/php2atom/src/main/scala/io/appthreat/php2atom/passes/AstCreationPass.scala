package io.appthreat.php2atom.passes

import better.files.File
import io.appthreat.php2atom.Config
import io.appthreat.php2atom.astcreation.AstCreator
import io.appthreat.php2atom.parser.Domain.PhpFile
import io.appthreat.php2atom.parser.{BatchOutput, PhpParser}
import io.appthreat.php2atom.utils.PhpSourceFiles
import io.appthreat.x2cpg.SourceFiles
import io.appthreat.x2cpg.ValidationMode
import io.appthreat.x2cpg.parse.ParseReporter
import io.appthreat.x2cpg.passes.frontend.AstCacheStore
import io.appthreat.x2cpg.passes.frontend.AstCacheStore.{CacheKey, ParsedUnit, resolveCacheDir}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.passes.ConcurrentWriterCpgPass
import org.slf4j.LoggerFactory

import java.nio.file.{Files, Paths}
import scala.util.{Failure, Success, Try}

class AstCreationPass(config: Config, cpg: Cpg, parser: PhpParser)(implicit
  withSchemaValidation: ValidationMode
) extends ConcurrentWriterCpgPass[String](cpg):

  private val logger = LoggerFactory.getLogger(this.getClass)

  private val cacheStore = new AstCacheStore(
    config.enableAstCache,
    resolveCacheDir(config.inputPath, config.cacheDir),
    onlyAstCache = false,
    trustedCacheDir = config.cacheDir != null && config.cacheDir.nonEmpty,
    cacheDirAnchor = Some(config.inputPath)
  )

  /** Temporary directory holding the batch generator's AST documents, when a batch run happened.
    *
    * Deliberately OUTSIDE the scanned input tree so batch output can never pollute the project or
    * be picked up by a later scan. Written once during [[batchOutput]] initialization and read by
    * [[finish]] on a different thread, hence `@volatile`.
    */
  @volatile private var batchOutputDir: Option[File] = None

  /** What a SINGLE batch generator run produced, `None` when batch ingestion is not applicable (a
    * generator without `--parser-info`/batch support, a single-file input path, or a batch run that
    * produced nothing), in which case every file takes the per-file path. Only the generator runs
    * here: each file's AST is decoded when the file is lowered, and released after that.
    *
    * Thread-safety: `lazy val` initialization is atomic and once-only in Scala, so the generator is
    * invoked exactly once per pass even though [[runOnPart]] runs concurrently; workers that arrive
    * while the batch is running block until its output is there.
    *
    * Deliberately NOT forced eagerly from [[generateParts]]: [[AstCacheStore.process]] takes
    * `createAst` by name and evaluates it only on a cache MISS, so a fully warm AST cache must keep
    * spawning no generator at all. Forcing this up front would re-parse the whole project on every
    * warm run and defeat the cache. The first cache miss forces it instead.
    */
  private lazy val batchOutput: Option[BatchOutput] = runBatch()

  private def runBatch(): Option[BatchOutput] =
    val inputFile = File(config.inputPath)
    // Batch mode ingests a directory; a single-file input keeps the per-file path.
    if !inputFile.isDirectory then None
    else if !parser.supportsBatch then
      logger.debug("Generator does not support batch ingestion; using per-file parsing.")
      None
    else
      Try {
          val outDir = File.newTemporaryDirectory("php2atom-batch-")
          batchOutputDir = Some(outDir)
          parser.generateDirectory(inputFile.canonicalPath, outDir.canonicalPath)
      } match
        case Success(Some(output)) if !output.isEmpty =>
            logger.debug(
              s"Batch ingestion produced ${output.size} AST document(s) in one generator run."
            )
            Some(output)
        case Success(_) =>
            logger.warn(
              "Batch ingestion is supported by the generator but produced no AST documents for " +
                  s"'${config.inputPath}'; falling back to per-file parsing."
            )
            None
        case Failure(exception) =>
            logger.warn(
              s"Batch ingestion failed for '${config.inputPath}': ${exception.getMessage}; " +
                  "falling back to per-file parsing."
            )
            None
    end if
  end runBatch

  /** Delete the batch scratch directory once every part has been processed. */
  override def finish(): Unit =
      try
        batchOutputDir.foreach(dir => Try(dir.delete(swallowIOExceptions = true)))
        batchOutputDir = None
      finally
        super.finish()

  private def relativeFilename(filename: String): String =
      if filename == config.inputPath then File(filename).name
      else File(config.inputPath).relativize(File(filename)).toString

  private def isIgnored(filename: String): Boolean =
    val rel = relativeFilename(filename)
    config.ignoredFilesRegex.matches(rel) ||
    config.defaultIgnoredFilesRegex.exists(_.matches(rel))

  /** The PHP files of the input, as [[PhpSourceFiles]] defines them. An ignored file is dropped
    * before its content is looked at.
    */
  override def generateParts(): Array[String] =
    val inputRoot = File(config.inputPath).path
    SourceFiles
        .determineMatching(config.inputPath) { path =>
            !isIgnored(File(path).pathAsString) && PhpSourceFiles.isPhpSource(path, inputRoot)
        }
        .toArray

  override def runOnPart(diffGraph: DiffGraphBuilder, filename: String): Unit =
      cacheStore.process(
        diffGraph,
        filename,
        cacheKey = fileCacheKey(filename),
        fingerprint = AstCreationPass.LoweringRevision,
        registerUsedTypes = _ => (),
        createAst = createAst(filename)
      )

  private def fileCacheKey(filename: String): Option[CacheKey] =
      Try {
          val path = Paths.get(filename).toAbsolutePath
          CacheKey(path.toString, Files.readAllBytes(path))
      }.toOption

  /** The batch-produced AST for `filename`, or `None` when there is no batch result to use.
    *
    * When no batch run happened at all this is a no-op, keeping the per-file path unchanged. When a
    * batch DID run but has no usable AST for this file, the miss is logged so a partially-complete
    * batch is diagnosable.
    */
  private def batchAstFor(filename: String): Option[PhpFile] =
      batchOutput.flatMap { output =>
        val ast = output.astOf(Try(File(filename).canonicalPath).getOrElse(filename))
        if ast.isEmpty then
          logger.debug(s"Batch output did not include $filename; parsing it individually.")
        ast
      }

  private def createAst(filename: String): Option[ParsedUnit] =
      batchAstFor(filename).orElse(parser.parseFile(filename, config.phpIni)) match
        case Some(parseResult) =>
            val diff = new AstCreator(
              relativeFilename(filename),
              parseResult,
              AstCreator.lineStartsOf(filename)
            )(
              using config.schemaValidation
            ).createAst()
            Some(ParsedUnit(diff))
        case None =>
            logger.debug(s"Could not parse file $filename. Results will be missing!")
            ParseReporter.record(
              ParseReporter.Frontend.Php,
              relativeFilename(filename),
              ParseReporter.Outcome.Unparsed,
              ParseReporter.Stage.Parse,
              parser
                  .failureReasonFor(Try(File(filename).canonicalPath).getOrElse(filename))
                  .getOrElse("the generator produced no AST for this file")
            )
            None
end AstCreationPass

object AstCreationPass:
  /** Part of every PHP file's AST cache key. Change it whenever [[AstCreator]] builds a different
    * AST for the same source, so that no build reads an AST an earlier one lowered.
    */
  private[passes] val LoweringRevision: String = "captures-and-spreads"
