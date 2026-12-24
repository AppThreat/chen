package io.appthreat.jimple2cpg

import better.files.File
import io.appthreat.jimple2cpg.passes.{AstCreationPass, ConfigFileCreationPass, SootAstCreationPass}
import io.appthreat.jimple2cpg.util.ProgramHandlingUtil.{ClassFile, extractClassesInPackageLayout}
import io.appthreat.jimple2cpg.util.{JdkClassSource, JdkClasses, JdkEnvironment}
import io.appthreat.x2cpg.X2Cpg.withNewEmptyCpg
import io.appthreat.x2cpg.X2CpgFrontend
import io.appthreat.x2cpg.datastructures.Global
import io.appthreat.x2cpg.passes.frontend.{MetaDataPass, TypeNodePass}
import io.shiftleft.codepropertygraph.Cpg
import org.slf4j.LoggerFactory
import soot.options.Options
import soot.{G, Scene}

import scala.jdk.CollectionConverters.{EnumerationHasAsScala, SeqHasAsJava}
import scala.language.postfixOps
import scala.util.Try

object Jimple2Cpg:
  val language = "JAVA"

  private val logger = LoggerFactory.getLogger(classOf[Jimple2Cpg])

  def apply(): Jimple2Cpg = new Jimple2Cpg()

class Jimple2Cpg extends X2CpgFrontend[Config]:

  import Jimple2Cpg.*

  private def sootLoadApk(inputs: List[File], framework: Option[String]): Unit =
    Options.v().set_process_dir(inputs.map(_.canonicalPath).asJava)
    framework match
      case Some(value) if value.nonEmpty =>
          Options.v().set_src_prec(Options.src_prec_apk)
          Options.v().set_force_android_jar(value)
          Options.v().setPhaseOption("dex", "ignore-errors:true")
      case _ =>
          Options.v().set_src_prec(Options.src_prec_apk_c_j)
    Options.v().set_search_dex_in_archives(true)
    Options.v().set_native_code(true)
    // workaround for Soot's bug while parsing large apk.
    // see: https://github.com/soot-oss/soot/issues/1256
    Options.v().setPhaseOption("jb", "use-original-names:true")

  /** Extract a split bundle (.apkm, .apks, .xapk) and return the apks that carry dalvik bytecode
    * for soot to process.
    *
    * These bundles are zip archives containing a base apk along with configuration splits (per-abi,
    * per-density and per-locale). Only the apks holding a classes*.dex file are relevant for code
    * analysis.
    *
    * @param input
    *   The bundle file.
    * @param tmpDir
    *   A temporary directory to extract the bundle into.
    * @return
    *   The apks containing dalvik bytecode, or all contained apks as a fallback when none could be
    *   inspected.
    */
  private[jimple2cpg] def extractApkBundle(input: File, tmpDir: File): List[File] =
    val bundleDir = tmpDir.createChild("apk-bundle", asDirectory = true)
    input.unzipTo(bundleDir)
    val apks    = bundleDir.listRecursively.filter(_.extension.contains(".apk")).toList
    val dexApks = apks.filter(apkContainsDex)
    if dexApks.nonEmpty then dexApks else apks

  /** Check whether an apk contains at least one dalvik executable. */
  private[jimple2cpg] def apkContainsDex(apk: File): Boolean =
      Try {
          val zip = new java.util.zip.ZipFile(apk.toJava)
          try zip.entries().asScala.exists(_.getName.endsWith(".dex"))
          finally zip.close()
      }.getOrElse(false)

  /** Load all class files from archives or directories recursively
    * @param recurse
    *   Whether to unpack recursively
    * @return
    *   The list of extracted class files whose package path could be extracted, placed on that
    *   package path relative to [[tmpDir]]
    */
  private def loadClassFiles(
    src: File,
    tmpDir: File,
    recurse: Boolean,
    onlyClasses: Boolean
  ): List[ClassFile] =
    val archiveFileExtensions = Set(".jar", ".war", ".zip", ".apkm", ".xapk")
    val (result, rootArchivePath) = extractClassesInPackageLayout(
      src,
      tmpDir,
      isClass = e => e.extension.contains(".class"),
      isArchive = e => e.extension.exists(archiveFileExtensions.contains),
      recurse,
      onlyClasses
    )
    result

  /** Extract all class files found, place them in their package layout and load them into soot.
    *
    * @param input
    *   The file/directory to traverse for class files.
    * @param tmpDir
    *   The directory to place the class files in their package layout
    * @param recurse
    *   Whether to unpack recursively
    * @param scalaSdk
    *   Scala library jar for parsing scala-built jars
    * @param onlyClasses
    *   Include only .class files
    * @param jdk
    *   Where the JDK classes are read from
    */
  private def sootLoad(
    input: File,
    tmpDir: File,
    recurse: Boolean,
    scalaSdk: Option[String],
    onlyClasses: Boolean,
    jdk: JdkClasses
  ): List[ClassFile] =
    JdkClassSource.configureSoot(jdk, tmpDir.canonicalPath +: scalaSdk.toSeq)
    val classFiles               = loadClassFiles(input, tmpDir, recurse, onlyClasses)
    val fullyQualifiedClassNames = classFiles.flatMap(_.fullyQualifiedClassName)
    fullyQualifiedClassNames.foreach { fqcn =>
      Scene.v().addBasicClass(fqcn)
      Try(Scene.v().loadClassAndSupport(fqcn)).getOrElse(null)
    }
    classFiles

  /** Apply the soot passes
    * @param tmpDir
    *   A temporary directory that will be used as the classpath for extracted class files
    */
  private def cpgApplyPasses(cpg: Cpg, config: Config, tmpDir: File): Unit =
    val input = File(config.inputPath)
    configureSoot(config, tmpDir)
    new MetaDataPass(cpg, language, config.inputPath).createAndApply()

    val globalFromAstCreation: () => Global = input.extension match
      case Some(".apk" | ".dex") if input.isRegularFile =>
          sootLoadApk(List(input), config.android)
          { () =>
            val astCreator = SootAstCreationPass(cpg, config)
            astCreator.createAndApply()
            astCreator.global
          }
      case Some(".apkm" | ".apks" | ".xapk") if input.isRegularFile =>
          sootLoadApk(extractApkBundle(input, tmpDir), config.android)
          { () =>
            val astCreator = SootAstCreationPass(cpg, config)
            astCreator.createAndApply()
            astCreator.global
          }
      case _ =>
          val classFiles =
              sootLoad(
                input,
                tmpDir,
                config.recurse,
                config.scalaSdk,
                config.onlyClasses,
                resolveJdkClasses(config)
              )
          { () =>
            val astCreator = AstCreationPass(classFiles, cpg, config)
            astCreator.createAndApply()
            astCreator.global
          }
    Scene.v().loadNecessaryClasses()

    val global = globalFromAstCreation()
    TypeNodePass
        .withRegisteredTypes(global.usedTypes.keys().asScala.toList, cpg)
        .createAndApply()
    new ConfigFileCreationPass(cpg).createAndApply()
  end cpgApplyPasses

  /** Where the JDK classes come from. A native image cannot use Soot's jrt:/ lookup, so it reads
    * the classes of an installed JDK instead; without one, the JDK types stay phantom.
    */
  private def resolveJdkClasses(config: Config): JdkClasses =
    val jdk = JdkClassSource.resolve(
      config.jdkPath,
      JdkEnvironment(excluded = Seq(java.nio.file.Paths.get(config.inputPath)))
    )
    jdk match
      case JdkClasses.Platform => logger.debug(s"JDK classes from ${jdk.describe}")
      case missing: JdkClasses.Missing =>
          logger.warn(
            s"No JDK found to resolve the JDK types (${missing.describe}). JDK classes will be " +
                "phantom, so type hierarchies above them are incomplete. Set JAVA_HOME or pass " +
                "--jdk-path to a JDK 8 or later."
          )
      case _ => logger.info(s"JDK classes from ${jdk.describe}")
    jdk

  override def createCpg(config: Config): Try[Cpg] =
      try
          withNewEmptyCpg(config.outputPath, config: Config) { (cpg, config) =>
              File.temporaryDirectory("jimple2cpg-").apply { tmpDir =>
                  cpgApplyPasses(cpg, config, tmpDir)
              }
          }
      finally
          G.reset()

  private def configureSoot(config: Config, outDir: File): Unit =
    if config.fullResolver then
      // full transitive resolution of all references
      Options.v().set_full_resolver(true)
      // set application mode
      Options.v().set_app(true)
      Options.v().set_whole_program(true)
      Options.v().setPhaseOption(
        "cg.spark",
        "enabled:true,on-fly-cg:true,propagator:worklist,safe-newinstance:true"
      )
      Options.v().setPhaseOption("cg.cha", "enabled:true")
      Options.v().setPhaseOption("tagger", "enabled:true")
    else
      Options.v().set_app(false)
      Options.v().set_whole_program(false)
    // don’t choke on missing classes in huge app frameworks
    Options.v().set_ignore_resolution_errors(true)
    Options.v().set_ignore_methodsource_error(true)
    // keep debugging info
    Options.v().set_keep_line_number(true)
    Options.v().set_keep_offset(true)
    // ignore library code
    Options.v().set_no_bodies_for_excluded(true)
    Options.v().set_allow_phantom_refs(true)
    Options.v().set_allow_phantom_elms(true)
    // keep variable names
    Options.v().setPhaseOption("jb.sils", "enabled:false")
    Options.v().setPhaseOption("jb", "use-original-names:true")
    // Keep exceptions
    Options.v().set_show_exception_dests(true)
    Options.v().set_omit_excepting_unit_edges(false)
    // output jimple
    Options.v().set_output_format(Options.output_format_jimple)
    Options.v().set_output_dir(outDir.canonicalPath)
    Options.v().set_dynamic_dir(config.dynamicDirs.asJava)
    Options.v().set_dynamic_package(config.dynamicPkgs.asJava)
  end configureSoot
end Jimple2Cpg
