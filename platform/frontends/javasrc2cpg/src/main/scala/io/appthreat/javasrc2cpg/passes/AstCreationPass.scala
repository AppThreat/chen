package io.appthreat.javasrc2cpg.passes

import better.files.File
import com.github.javaparser.ast.CompilationUnit
import com.github.javaparser.resolution.TypeSolver
import com.github.javaparser.symbolsolver.JavaSymbolSolver
import com.github.javaparser.symbolsolver.javaparsermodel.JavaParserFacade
import com.github.javaparser.symbolsolver.resolution.typesolvers.{
    JarTypeSolver,
    ReflectionTypeSolver
}
import io.appthreat.javasrc2cpg.JavaSrc2Cpg.JavaSrcEnvVar
import io.appthreat.javasrc2cpg.typesolvers.noncaching.JdkJarTypeSolver
import io.appthreat.javasrc2cpg.typesolvers.{EagerSourceTypeSolver, SimpleCombinedTypeSolver}
import io.appthreat.javasrc2cpg.util.SourceParser
import io.appthreat.javasrc2cpg.{Config, JavaSrc2Cpg, util}
import io.appthreat.x2cpg.datastructures.Global
import io.appthreat.x2cpg.utils.{JdkHomes, NativeImage}
import io.appthreat.x2cpg.utils.dependency.DependencyResolver
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.passes.ConcurrentWriterCpgPass
import org.slf4j.LoggerFactory

import java.nio.file.{Path, Paths}
import scala.collection.mutable
import scala.util.{Success, Try}

object AstCreationPass:

  /** The solvers for JDK types, in the order they are asked: the JDK's own classes, then reflection
    * on the running JVM's. In a native image reflection finds a JDK class but none of its members,
    * so a call through that class stays unresolved; there reflection is only asked when no JDK
    * classes were found.
    */
  private[javasrc2cpg] def jdkSolvers(
    jdk: Option[JdkJarTypeSolver],
    inNativeImage: Boolean
  ): List[TypeSolver] =
    // A JDK home without readable classes can still hold a jar of its tools
    val jdkFound = jdk.exists(_.knownPackagePrefixes.contains("java.lang"))
    jdk.toList ++ Option.when(!inNativeImage || !jdkFound)(new ReflectionTypeSolver()).toList

class AstCreationPass(config: Config, cpg: Cpg, sourcesOverride: Option[List[String]] = None)
    extends ConcurrentWriterCpgPass[String](cpg):

  private val logger = LoggerFactory.getLogger(getClass)

  val global: Global = new Global()

  private val sourceFilenames = SourceParser.getSourceFilenames(config, sourcesOverride)

  /** The dependency jars the types were resolved from, sorted. The callsites slice of the atom
    * reads them to map a class to the Maven artifact that carries it.
    */
  val dependencyJarPaths: List[String] = getDependencyList(config.inputPath).sorted

  val (sourceParser, symbolSolver, packagesJarMappings) =
      initParserAndUtils(config, sourceFilenames, dependencyJarPaths)

  protected def jdkSolvers(jdk: Option[JdkJarTypeSolver]): List[TypeSolver] =
      AstCreationPass.jdkSolvers(jdk, NativeImage.inImage)

  override def generateParts(): Array[String] = sourceFilenames

  override def runOnPart(diffGraph: DiffGraphBuilder, filename: String): Unit =
    val relativeFilename = Path.of(config.inputPath).relativize(Path.of(filename)).toString
    sourceParser.parseAnalysisFile(relativeFilename) match
      case Some(compilationUnit) =>
          symbolSolver.inject(compilationUnit)
          diffGraph.absorb(
            new AstCreator(
              relativeFilename,
              compilationUnit,
              global,
              symbolSolver,
              packagesJarMappings
            )(
              using config.schemaValidation
            ).createAst()
          )

      case None =>

  /** Clear JavaParser caches. Should only be invoked after we no longer need JavaParser, e.g. as
    * soon as we've built the AST layer for all files.
    */
  def clearJavaParserCaches(): Unit =
      JavaParserFacade.clearInstances()

  private def initParserAndUtils(
    config: Config,
    sourceFilenames: Array[String],
    dependencies: List[String]
  ): (SourceParser, JavaSymbolSolver, mutable.Map[String, mutable.Set[String]]) =
    val sourceParser = util.SourceParser(config, dependencies.exists(_.contains("lombok")))
    val (symbolSolver, packagesJarMappings) =
        createSymbolSolver(config, dependencies, sourceParser, sourceFilenames)
    (sourceParser, symbolSolver, packagesJarMappings)

  private def getDependencyList(inputPath: String): List[String] =
      if config.fetchDependencies then
        DependencyResolver.getDependencies(Paths.get(inputPath)) match
          case Some(deps) => deps.toList
          case None =>
              List()
      else
        List()

  private def createSymbolSolver(
    config: Config,
    dependencies: List[String],
    sourceParser: SourceParser,
    sourceFilenames: Array[String]
  ): (JavaSymbolSolver, mutable.Map[String, mutable.Set[String]]) =
    val combinedTypeSolver = new SimpleCombinedTypeSolver()
    val symbolSolver       = new JavaSymbolSolver(combinedTypeSolver)

    val jdkPathFromEnvVar = Option(System.getenv(JavaSrcEnvVar.JdkPath.name))
    val jdkPath = (config.jdkPath, jdkPathFromEnvVar) match
      case (None, None) =>
          val javaHome = System.getProperty("java.home")
          if javaHome != null && javaHome.nonEmpty then javaHome
          else System.getenv("JAVA_HOME")
      case (None, Some(jdkPath)) =>
          jdkPath

      case (Some(jdkPath), _) =>
          jdkPath
    // A native image has no java.home and may have no JAVA_HOME, or one that names no usable JDK
    val jdkJarTypeSolver =
      val configured =
          Option(jdkPath).filter(_.nonEmpty).map(JdkJarTypeSolver.fromJdkPath)
      if NativeImage.inImage && !configured.exists(_.knownPackagePrefixes.contains("java.lang"))
      then
        val homes = JdkHomes.candidates(None, excluded = Seq(Paths.get(config.inputPath)))
        val found = JdkJarTypeSolver.fromInstalledJdk(homes)
        if found.isDefined && Option(jdkPath).exists(_.nonEmpty) then
          logger.warn(s"No JDK classes found at '$jdkPath': using those of an installed JDK.")
        found.orElse(configured)
      else configured
    if NativeImage.inImage && !jdkJarTypeSolver.exists(_.knownPackagePrefixes.contains("java.lang"))
    then
      logger.warn(
        s"No JDK classes found${Option(jdkPath).filter(_.nonEmpty).fold("")(p => s" at '$p'")}: " +
            "JDK types resolve only partly. Set JAVA_HOME or pass the JDK path."
      )
    // Non-caching solvers are asked in the reverse order of their addition, so the dependency jars
    // added below come first
    jdkSolvers(jdkJarTypeSolver).reverse.foreach(
      combinedTypeSolver.addNonCachingTypeSolver
    )
    val relativeSourceFilenames =
        sourceFilenames.map(filename =>
            Path.of(config.inputPath).relativize(Path.of(filename)).toString
        )

    val sourceTypeSolver =
        EagerSourceTypeSolver(
          relativeSourceFilenames,
          sourceParser,
          combinedTypeSolver,
          symbolSolver
        )
    combinedTypeSolver.addCachingTypeSolver(sourceTypeSolver)
    // Add solvers for inference jars
    val jarsList = config.inferenceJarPaths.flatMap(recursiveJarsFromPath).toList
    (jarsList ++ dependencies)
        .flatMap { path =>
            Try(new JarTypeSolver(path)).toOption
        }
        .foreach { combinedTypeSolver.addNonCachingTypeSolver(_) }
    (symbolSolver, jdkJarTypeSolver.map(_.packagesJarMappings).getOrElse(mutable.Map.empty))
  end createSymbolSolver

  private def recursiveJarsFromPath(path: String): List[String] =
      Try(File(path)) match
        case Success(file) if file.isDirectory =>
            file.listRecursively
                .map(_.canonicalPath)
                .filter(_.endsWith(".jar"))
                .toList

        case Success(file) if file.canonicalPath.endsWith(".jar") =>
            List(file.canonicalPath)

        case _ =>
            Nil
end AstCreationPass
