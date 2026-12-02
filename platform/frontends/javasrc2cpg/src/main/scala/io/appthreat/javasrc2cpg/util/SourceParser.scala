package io.appthreat.javasrc2cpg.util

import better.files.File
import Delombok.DelombokMode
import Delombok.DelombokMode.*
import io.appthreat.x2cpg.SourceFiles
import io.appthreat.x2cpg.parse.ParseReporter
import io.appthreat.x2cpg.utils.SourceDecoding
import com.github.javaparser.{JavaParser, ParseResult, ParserConfiguration}
import com.github.javaparser.ParserConfiguration.LanguageLevel
import com.github.javaparser.ast.CompilationUnit
import com.github.javaparser.ast.Node.Parsedness
import io.appthreat.javasrc2cpg.{Config, JavaSrc2Cpg}

import scala.collection.mutable
import scala.jdk.CollectionConverters.*
import scala.jdk.OptionConverters.RichOptional
import java.nio.file.Path
import java.nio.file.Paths
import java.util.concurrent.ConcurrentHashMap
import java.nio.charset.MalformedInputException
import java.nio.charset.Charset
import java.nio.charset.StandardCharsets
import scala.util.Try
import scala.util.Success
import org.slf4j.LoggerFactory

class SourceParser protected[util] (originalInputPath: Path, analysisRoot: Path, typesRoot: Path):

  private val logger = LoggerFactory.getLogger(this.getClass)

  /** Parse the given file into a JavaParser CompliationUnit that will be used for creating the CPG
    * AST.
    *
    * @param relativeFilename
    *   path to the input file relative to the project root.
    */
  def parseAnalysisFile(relativeFilename: String): Option[CompilationUnit] =
    val analysisFilename = analysisRoot.resolve(relativeFilename).toString
    // Need to store tokens for position information.
    fileIfExists(analysisFilename) match
      case Some(file) => parse(file, storeTokens = true, Some(relativeFilename))
      case None       =>
          // The file was there when the sources were enumerated; without this the loss is silent
          logger.debug(
            s"File '$relativeFilename' was enumerated as a source but is gone, so it is left out"
          )
          ParseReporter.record(
            ParseReporter.Frontend.JavaSrc,
            relativeFilename,
            ParseReporter.Outcome.Unparsed,
            ParseReporter.Stage.Parse,
            "file was gone when the parser reached it"
          )
          None

  /** Parse the given file into a JavaParser CompliationUnit that will be used for reading type
    * information. These should not be used for determining the structure of the AST.
    *
    * @param relativeFilename
    *   path to the input file relative to the project root.
    */
  def parseTypesFile(relativeFilename: String): Option[CompilationUnit] =
    val typesFilename = typesRoot.resolve(relativeFilename).toString
    fileIfExists(typesFilename).flatMap(parse(_, storeTokens = false))

  def fileIfExists(filename: String): Option[File] =
    val file = File(filename)

    Option.when(file.exists)(file)

  def getTypesFileLines(relativeFilename: String): Try[Iterable[String]] =
    val typesFilename = typesRoot.resolve(relativeFilename).toString
    Try(File(typesFilename).lines(using Charset.defaultCharset()))
        .orElse(Try(File(typesFilename).lines(using StandardCharsets.ISO_8859_1)))

  def doesTypesFileExist(relativeFilename: String): Boolean =
      File(typesRoot.resolve(relativeFilename)).isRegularFile

  private val encodings = new SourceEncoding(originalInputPath)

  /** The file decoded with the charset its build compiles it with (see [[SourceEncoding]]). A
    * delomboked copy is found by its original's path.
    */
  private def textOf(file: File): String =
    val original = Try(originalInputPath.resolve(analysisRoot.relativize(file.path)))
        .filter(_ => file.path.startsWith(analysisRoot))
        .getOrElse(file.path)
    SourceDecoding.read(file.path, encodings.forFile(original)).text

  protected[util] def runJavaParser(
    javaParserConfig: ParserConfiguration,
    text: String
  ): ParseResult[CompilationUnit] =
      new JavaParser(javaParserConfig).parse(text)

  /** Parse `file`. `analysisFile`, set only on the analysis path, names the file relative to the
    * project root so a file JavaParser cannot read can be recorded; types files are auxiliary and
    * their failures are not losses from the graph.
    */
  private def parse(
    file: File,
    storeTokens: Boolean,
    analysisFile: Option[String] = None
  ): Option[CompilationUnit] =
    val text = textOf(file)
    // Unicode escapes are translated before lexing, as javac does (JLS 3.3): `// \u000a code()`
    // compiles code() and `int \u0061b` declares ab. Node positions stay those of the file.
    // Lexical preservation cannot follow the translation; for files without escapes it stays on
    // because it changes `Node.toString()`, which feeds CPG `CODE` properties.
    val hasEscapes = text.contains("\\u")
    val javaParserConfig =
        new ParserConfiguration()
            .setLanguageLevel(LanguageLevel.BLEEDING_EDGE)
            .setAttributeComments(false)
            .setLexicalPreservationEnabled(!hasEscapes)
            .setStoreTokens(storeTokens)
            .setPreprocessUnicodeEscapes(hasEscapes)
    val parseResultOpt =
        try Some(runJavaParser(javaParserConfig, text))
        catch
          case err @ (_: StackOverflowError | _: LinkageError) =>
              val reason = ParseReporter.describe(err)
              val label  = analysisFile.getOrElse(file.pathAsString)
              // A LinkageError, such as a field missing from a native image's reflection
              // metadata, is a defect in the build rather than in the input, so it is not quiet.
              val message = s"Unable to parse '$label', so it is left out: $reason"
              if err.isInstanceOf[LinkageError] then logger.warn(message)
              else logger.debug(message)
              analysisFile.foreach { rel =>
                  ParseReporter.record(
                    ParseReporter.Frontend.JavaSrc,
                    rel,
                    ParseReporter.Outcome.Unparsed,
                    ParseReporter.Stage.Parse,
                    reason
                  )
              }
              None

    parseResultOpt.flatMap { parseResult =>
      def problemsText: String =
          parseResult.getProblems.asScala.map(problem => problem.getMessage).mkString("; ")

      parseResult.getResult.toScala match
        case Some(result) if result.getParsed == Parsedness.PARSED =>
            analysisFile.foreach(file =>
                if !parseResult.getProblems.isEmpty then
                  // Recovered enough to be in the graph, but the parser still reported problems
                  logger.debug(s"Parsed '$file' with problems: $problemsText")
                  ParseReporter.record(
                    ParseReporter.Frontend.JavaSrc,
                    file,
                    ParseReporter.Outcome.Partial,
                    ParseReporter.Stage.Parse,
                    problemsText
                  )
            )
            Some(result)
        case _ =>
            analysisFile.foreach(file =>
              val reason =
                  if parseResult.getProblems.isEmpty then "JavaParser produced no AST"
                  else problemsText
              logger.debug(s"Unable to parse '$file', so it is left out: $reason")
              ParseReporter.record(
                ParseReporter.Frontend.JavaSrc,
                file,
                ParseReporter.Outcome.Unparsed,
                ParseReporter.Stage.Parse,
                reason
              )
            )
            None
      end match
    }
  end parse
end SourceParser

object SourceParser:

  def apply(config: Config, hasLombokDependency: Boolean): SourceParser =
    val canonicalInputPath = File(config.inputPath).canonicalPath
    val (analysisDir, typesDir) =
        getAnalysisAndTypesDirs(
          canonicalInputPath,
          config.delombokJavaHome,
          config.delombokMode,
          hasLombokDependency
        )
    new SourceParser(Path.of(canonicalInputPath), Path.of(analysisDir), Path.of(typesDir))

  def getSourceFilenames(
    config: Config,
    sourcesOverride: Option[List[String]] = None
  ): Array[String] =
      SourceFiles.determine(
        config.inputPath,
        JavaSrc2Cpg.sourceFileExtensions,
        ignoredDefaultRegex = Option(JavaSrc2Cpg.DefaultIgnoredFilesRegex),
        ignoredFilesRegex = Option(config.ignoredFilesRegex),
        ignoredFilesPath = Option(config.ignoredFiles)
      ).toArray

  /** Implements the logic described in the option description for the "delombok-mode" option:
    *   - no-delombok: do not run delombok.
    *   - default: run delombok if a lombok dependency is found and analyse delomboked code.
    *   - types-only: run delombok, but use it for type information only
    *   - run-delombok: run delombok and analyse delomboked code
    *
    * @return
    *   the tuple (analysisRoot, typesRoot) where analysisRoot is used to locate source files for
    *   creating the AST and typesRoot is used for locating source files from which to extract type
    *   information.
    */
  private def getAnalysisAndTypesDirs(
    originalDir: String,
    delombokJavaHome: Option[String],
    delombokMode: Option[String],
    hasLombokDependency: Boolean
  ): (String, String) =
      analysisAndTypesDirs(
        originalDir,
        Delombok.run(originalDir, delombokJavaHome),
        delombokMode,
        hasLombokDependency
      )

  /** [[getAnalysisAndTypesDirs]] given what delombok produced. Where it could not run (no `java` to
    * fork with lombok on its class path: a native image has none), the original sources are
    * analysed as they are; an empty root would resolve every file against the working directory and
    * find none of them.
    */
  private[util] def analysisAndTypesDirs(
    originalDir: String,
    delombokDir: => String,
    delombokMode: Option[String],
    hasLombokDependency: Boolean
  ): (String, String) =
    lazy val delomboked = delombokDir
    if delomboked.nonEmpty then
      Delombok.parseDelombokModeOption(delombokMode) match
        case Default if hasLombokDependency =>
            (delomboked, delomboked)

        case Default => (originalDir, originalDir)

        case NoDelombok => (originalDir, originalDir)

        case TypesOnly => (originalDir, delomboked)

        case RunDelombok => (delomboked, delomboked)
    else (originalDir, originalDir)
  end analysisAndTypesDirs
end SourceParser
