package io.appthreat.edg2atom.parser

import io.appthreat.c2cpg.Config
import io.appthreat.edg2atom.astcreation.AstCreator
import io.appthreat.c2cpg.parser.{
    CompilerFamily,
    CompilerIdentity,
    DefaultDefines,
    PredefinedMacros,
    ProjectSources,
    SourceLanguage,
    Toolchains,
    UnitSettings
}
import io.appthreat.c2cpg.utils.IncludeAutoDiscovery
import io.appthreat.x2cpg.parse.{ParseReporter, ParseUnitRecord, UnitSettingsReporter}
import org.slf4j.LoggerFactory

import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths}
import java.util.concurrent.{ConcurrentHashMap, TimeUnit}
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** Runs edga, the EDG-based exporter, on one translation unit and reads what it writes.
  *
  * The binary is the `edga.path` system property, else `EDGA_PATH`, else `edga` on the `PATH`. Each
  * unit is parsed as the project's compiler would: the compiler's own predefined macros (as the CDT
  * frontend collects them) instead of the front end's tables, its system include directories as
  * system directories, and the project's includes and defines. Every path it hands over, the root,
  * the unit, the include directories and the preincludes, goes in the spelling the file system
  * resolves: the exporter judges project membership by comparing those paths byte by byte, so they
  * must be named the same way, whichever spelling the compilation database carries.
  */
final class EdgaRunner(config: Config, sources: ProjectSources):

  private val logger = LoggerFactory.getLogger(getClass)

  /** The project root as the file system resolves it: the exporter compares each file's
    * canonicalised path with this one byte by byte, and reports the match as its `inRoot` flag.
    */
  private val root = AstCreator.realPath(Paths.get(config.inputPath))

  private val macroFiles = new ConcurrentHashMap[String, Path]()

  /** The real paths of the preinclude macro files this runner wrote: the front end sees them as
    * headers, but they are this tool's own artifacts, not the project's or a library's.
    */
  def macroFilePaths: Set[String] =
      macroFiles.values().asScala.map(p => AstCreator.realPath(p).toString).toSet

  /** The exporter to run: named by system property, environment or the absolute `PATH` directories
    * outside the scanned project, never by a bare name looked up in the working directory.
    */
  val executable: Option[String] =
      EdgaRunner.locate(Seq(Paths.get(config.inputPath)))

  /** What identifies the edga build: its version, the EDG commit and its configuration. An AST
    * built by another build is not reused.
    */
  lazy val identity: String =
      executable.flatMap { exe =>
          Try {
              val process = new ProcessBuilder(exe, "--edga-version").redirectErrorStream(true)
                  .start()
              val out = new String(process.getInputStream.readAllBytes(), StandardCharsets.UTF_8)
              process.waitFor(30, TimeUnit.SECONDS)
              out.trim
          }.toOption
      }.getOrElse("")

  /** The unit's document, or None when edga could not be run or wrote nothing. */
  def exportUnit(file: Path, timeoutSeconds: Long): Option[EdgaUnit] =
      executable.flatMap { exe =>
        val out = Files.createTempFile("edga-", ".json")
        try
          // the unit in the same resolved spelling as the root: the exporter's in-root check
          // compares the two byte by byte, so a directory the two sides name differently (the 8.3
          // short name a Windows temporary directory carries, which the exporter's own
          // canonicalisation keeps) reads the unit as someone else's, and its bodies are not
          // exported. The file to write keeps its own name: the exporter only writes there.
          val relative          = ParseReporter.relativeTo(config.inputPath, file.toString)
          val frontEndArguments = arguments(file)
          val command = (Seq(exe) ++ frontEndArguments ++ Seq(
            "--edga-root",
            root.toString,
            "--edga-out",
            out.toString,
            AstCreator.realPath(file).toString
          )).asJava
          // the report keeps the command line exactly as it runs, temporary document file
          // included, whatever the export makes of it
          if UnitSettingsReporter.isEnabled then
            UnitSettingsReporter.recordCommandLine(relative, command.asScala.toSeq)
          val process = new ProcessBuilder(command)
              .redirectErrorStream(true)
              .redirectOutput(ProcessBuilder.Redirect.DISCARD)
              .start()
          val exported =
              if !process.waitFor(timeoutSeconds, TimeUnit.SECONDS) then
                process.destroyForcibly()
                logger.warn(s"edga timed out on $file")
                None
              else if Files.size(out) == 0 then None
              else Some(EdgaUnit.parseBytes(Files.readAllBytes(out)))
          // a unit the export read is the edg frontend's: the settings record the shared settings
          // code made for it under the c frontend goes, so the report names the unit once. A unit
          // the export cannot read keeps it, for the CDT fallback parses the unit with those
          // settings.
          if exported.isDefined then UnitSettingsReporter.drop(ParseReporter.Frontend.C, relative)
          exported
        catch
          case e: Exception =>
              logger.warn(s"edga failed on $file: ${e.getMessage}")
              None
        finally Files.deleteIfExists(out)
        end try
      }

  /** The front end's options for `file`. */
  def arguments(file: Path): Seq[String] =
    val settings = sources.settingsFor(file)
    val cpp      = settings.language == SourceLanguage.Cpp
    // the compiler the unit's flags name (a compilation database), else the host's; a compiler
    // that cannot be asked (MSVC) has its macros in the unit's settings already
    val identity = settings.compiler.orElse(
      Option.when(!settings.definedSymbols.contains("_MSC_VER"))(
        EdgaRunner.hostIdentity(config, settings.language)
      ).flatten
    )
    val facts   = identity.flatMap(PredefinedMacros.ofCompiler(_, None))
    val macros  = facts.map(_.macros).getOrElse(settings.definedSymbols)
    val dialect = EdgaRunner.dialectOptions(macros, cpp, entryOf(file))
    // the type-trait builtins (`__is_same(T, U)` and the rest), which C++ standard libraries use
    // without a feature check: every compiler the macros come from has them, but the front end
    // enables them only above the GNU 4.2.1 clang reports
    val standard =
        if cpp then
          Seq(
            EdgaRunner.cppStandardOption(
              settings.standard.getOrElse(config.cppStandard),
              microsoft = dialect.contains("--microsoft")
            ),
            "--type_traits_helpers"
          )
        else Seq(EdgaRunner.cStandardOption(settings.standard.orNull))
    val written =
        if cpp then settings.standard.orElse(Option(config.cppStandard).filter(_.trim.nonEmpty))
        else settings.standard
    val strictness = EdgaRunner.strictnessOptions(written, dialect)
    // every directory in the spelling the file system resolves, so the split between the project's
    // include directories and the system's, and the root check it turns on, names each side the
    // same way: a project `-I` the database spells by its 8.3 short name against a root in its
    // long form would land in `--sys_include`, where the exporter marks every file it holds a
    // system file, whatever its directory
    val systemDirs =
        facts.map(_.systemIncludePaths).getOrElse(Seq.empty).map(AstCreator.realPath)
    val (projectIncludes, otherIncludes) =
        settings.includePaths.map(AstCreator.realPath).filterNot(systemDirs.contains)
            .partition(_.startsWith(root))
    // then the roots the CDT frontend would find the project's headers from by their trailing
    // path segments, which a build passes but an analysis may not be told
    val inferred = sources.inferredIncludeRoots.map(AstCreator.realPath)
        .filterNot(projectIncludes.contains)
        .filterNot(EdgaRunner.shadowsSystemHeaders(_, systemDirs))
    val includes = (projectIncludes ++ inferred).flatMap(p => Seq("-I", p.toString)) ++
        (otherIncludes ++ systemDirs).distinct.flatMap(p => Seq("--sys_include", p.toString))
    // the compiler's macros, without those the front end defines from its own options
    val predefinedFile = macroFile(macros)
    val userDefines = settings.definedSymbols.filterNot((k, v) =>
        macros.contains(k) || EdgaRunner.ParserShims(k) || EdgaRunner.isKeywordShim(k, v)
    )
        .toSeq.sorted.flatMap((k, v) => Seq("--define_macro", if v.isEmpty then k else s"$k=$v"))
    // libc++'s vectorized algorithms are alias templates of clang's dependent-size vector types,
    // which the front end cannot instantiate; libc++ leaves them out when optimizing for size
    val libcxx =
        if cpp && (otherIncludes ++ systemDirs).exists(_.endsWith(Paths.get("c++", "v1"))) then
          Seq("--define_macro", "__OPTIMIZE_SIZE__")
        else Seq.empty
    // a file the build force-includes is the project's own as its spelling says: resolved like
    // every other path, a header under the root keeps its bodies when the database names it by
    // another spelling than the root's
    val forced =
        settings.includeFiles.flatMap(f => Seq("--preinclude", AstCreator.realPath(f).toString)) ++
            settings.macroFiles.flatMap(f =>
                Seq("--preinclude_macros", AstCreator.realPath(f).toString)
            )
    // the parse report's units section for the unit: how the front end is set up to parse it, and
    // where its macros came from; exportUnit adds the exact command line when the export runs
    if UnitSettingsReporter.isEnabled then
      val unit      = file.toAbsolutePath.normalize
      val unitFlags = sources.database.flatMap(_.commandFor(unit)).map(_.flags)
      val macrosSource = facts match
        case Some(_) =>
            // the compiler the settings carry when they named one; the host's otherwise
            if settings.compiler.isDefined then settings.macroSource
            else UnitSettingsReporter.MacroSource.Host
        case None => settings.macroSource
      UnitSettingsReporter.record(
        ParseUnitRecord(
          frontend = ParseReporter.Frontend.Edg,
          file = ParseReporter.relativeTo(config.inputPath, file.toString),
          driver = unitFlags.flatMap(_.compiler).getOrElse(""),
          entry = unitFlags
              .map(f => f.entry.getOrElse(UnitSettingsReporter.MacroSource.Unknown))
              .getOrElse(""),
          macroSource = macrosSource,
          language = if cpp then UnitSettingsReporter.Language.Cpp
          else UnitSettingsReporter.Language.C,
          standard = settings.standard.getOrElse(""),
          macroFingerprint = UnitSettingsReporter.macroFingerprint(macros),
          // the search order the front end is given: the project's include roots, then the ones
          // inferred for it, then the rest as system directories
          includeDirectories =
              (projectIncludes ++ inferred ++ (otherIncludes ++ systemDirs).distinct)
                  .map(_.toString),
          forcedIncludes = (settings.includeFiles ++ settings.macroFiles).map(f =>
              AstCreator.realPath(f).toString
          ),
          ownedHeaders = sources.headersOwnedBy(unit).map(header =>
              ParseReporter.relativeTo(config.inputPath, header.toString)
          )
        )
      )
    end if
    // a compiler macro the front end also defines keeps the front end's value, which describes what
    // it implements, without an error for the attempted redefinition
    Seq("--clear_flag=use_predefined_macro_file", "--diag_suppress=46") ++ dialect ++
        strictness ++ standard ++
        Seq("--preinclude_macros", AstCreator.realPath(predefinedFile).toString) ++
        includes ++ userDefines ++ libcxx ++ EdgaRunner.float128Shim(this.identity, macros, cpp) ++
        EdgaRunner.c23VaStartShim(standard) ++ forced
  end arguments

  /** The driver table entry the unit's compile command matched, whose dialect the front end is
    * given. A unit outside the database, a header among them, is read by its macros alone.
    */
  private def entryOf(file: Path): Option[Toolchains.Entry] =
      sources.database.flatMap(_.commandFor(file)).map(_.flags).flatMap(_.entry)
          .flatMap(Toolchains.entryNamed)

  private def macroFile(macros: Map[String, String]): Path =
    val text = macros.toSeq.sorted.filterNot((k, v) =>
        EdgaRunner.FrontEndOwned(k.takeWhile(_ != '(')) || EdgaRunner.ParserShims(k) ||
            EdgaRunner.isKeywordShim(k, v)
    ).map {
        (k, v) => s"#define $k $v"
    }.mkString("", "\n", "\n")
    macroFiles.computeIfAbsent(
      text,
      t =>
        val f = Files.createTempFile("edga-macros-", ".h")
        f.toFile.deleteOnExit()
        Files.writeString(f, t)
        f
    )
end EdgaRunner

object EdgaRunner:

  /** Macros the front end defines from its own options, or cannot honour. */
  val FrontEndOwned: Set[String] = Set(
    "__STDC__",
    "__STDC_VERSION__",
    "__STDC_HOSTED__",
    "__cplusplus",
    "__FILE__",
    "__LINE__",
    "__DATE__",
    "__TIME__",
    "__COUNTER__",
    "__BASE_FILE__",
    "__INCLUDE_LEVEL__",
    // Apple's blocks extension, which the front end does not parse
    "__BLOCKS__",
    // ARM's NEON intrinsics are clang builtins the front end does not implement: without these,
    // code takes its portable paths
    "__ARM_NEON",
    "__ARM_NEON__",
    "__ARM_NEON_FP"
  )

  /** What the C/C++ parser settings define only because that parser cannot evaluate them, all of
    * which the front end implements: the `#if` operators compilers provide (`__has_builtin(x)` and
    * the rest), and `export` as nothing for module interface units.
    */
  val ParserShims: Set[String] =
      UnitSettings.FeatureTests.keySet ++ Set("__has_include(x)", "__has_include_next(x)", "export")

  /** The MSVC keywords the C/C++ parser settings spell as attributes where the compiler is not
    * known (`__asm` as `__attribute((asm))`), which the front end parses itself. Passed on, they
    * break the headers that use them: the macOS SDK names symbols with `__asm` (`__DARWIN_ALIAS`),
    * and the x86 intrinsics headers declare `__m128`.
    */
  def isKeywordShim(name: String, value: String): Boolean =
      DefaultDefines.DEFAULT_CALL_CONVENTIONS.get(name).contains(value)

  /** The front end's option for a `-std` spelling (`c++17`, `gnu++2a`, `c++latest`), C++17 when
    * none is given or the front end has no mode for it. The Microsoft dialect has standards of its
    * own (`--ms_c++17` for MSVC's `/std:c++17`): they turn on what that Visual Studio version
    * supports, which its standard library headers are written for - the ISO options leave parts of
    * them unparsable.
    */
  def cppStandardOption(standard: String, microsoft: Boolean = false): String =
    val std =
        Option(standard).map(_.trim.toLowerCase.stripPrefix("gnu").stripPrefix("c")).getOrElse("")
    if microsoft then
      std match
        // MSVC's baseline, and its default: it has no mode before C++14
        case "" | "++98" | "++03" | "++11" | "++0x" | "++14" | "++1y" => "--ms_c++14"
        case "++20" | "++2a"                                          => "--ms_c++20"
        // the front end's Microsoft C++23 needs a newer compiler than its version table gives
        // (19.43); its latest mode has no such floor
        case "++23" | "++2b" | "++26" | "++2c" | "++latest" => "--ms_c++latest"
        case _                                              => "--ms_c++17"
    else
      std match
        case "++98" | "++03"              => "--c++03"
        case "++11" | "++0x"              => "--c++11"
        case "++14" | "++1y"              => "--c++14"
        case "++20" | "++2a"              => "--c++20"
        case "++23" | "++2b"              => "--c++23"
        case "++26" | "++2c" | "++latest" => "--c++26"
        case _                            => "--c++17"
  end cppStandardOption

  /** Whether a directory holds a header a system directory also has (`time.h`): as an include
    * directory it would be found first for `<time.h>`.
    */
  def shadowsSystemHeaders(dir: Path, systemDirs: Seq[Path]): Boolean =
      Try(Files.list(dir)).toOption.exists { entries =>
          try
              entries.iterator.asScala.filter(Files.isRegularFile(_)).map(_.getFileName.toString)
                  .exists(name => systemDirs.exists(d => Files.isRegularFile(d.resolve(name))))
          finally entries.close()
      }

  /** The front end's option for a C `-std` (`c99`, `gnu11`, `iso9899:2011`), C17 when none is given
    * or the front end has no mode for it.
    */
  def cStandardOption(standard: String): String =
      Option(standard).map(_.trim.toLowerCase.stripPrefix("gnu").stripPrefix("c")).getOrElse(
        ""
      ) match
        case "89" | "90" | "iso9899:1990" | "iso9899:199409" => "--c89"
        case "99" | "9x" | "iso9899:1999"                    => "--c99"
        case "11" | "1x" | "iso9899:2011"                    => "--c11"
        case "2x" | "23" | "iso9899:2024"                    => "--c23"
        case _                                               => "--c17"

  /** Whether the front end emulates GCC's and Clang's own dialect (`-std=gnu17`, their default) or
    * the ISO one (`-std=c17`). Given a `--c*` mode it takes the ISO one, which defines
    * `__STRICT_ANSI__` on Linux: glibc and musl then leave out what POSIX and GNU add (`strdup`,
    * `popen`, `M_PI`), and calls of those become implicit declarations returning `int`. A unit is
    * parsed in the ISO dialect only when its `-std` names it.
    */
  def strictnessOptions(standard: Option[String], dialect: Seq[String]): Seq[String] =
      if !dialect.exists(Set("--gcc", "--g++", "--clang")) then Seq.empty
      else
        val iso = standard.map(_.trim.toLowerCase).exists(s =>
            s.startsWith("c") || s.startsWith("iso9899")
        )
        Seq(if iso then "--strict_gnu" else "--no_strict_gnu")

  /** GCC 15 and Clang 21 define C23's `va_start` with `__builtin_c23_va_start`, which the front end
    * does not have: it would read as a call of an undeclared function, not a `va_start`. The shim
    * keeps the last named parameter when one is given (`va_start(ap, n)`); C23's one-argument form
    * becomes `__builtin_va_start(ap, 0)`, which the front end warns about but accepts.
    */
  def c23VaStartShim(standard: Seq[String]): Seq[String] =
      if !standard.contains("--c23") then Seq.empty
      else
        Seq(
          "--define_macro",
          "__builtin_c23_va_start(...)=__edga_va_start(__VA_ARGS__, 0, 0)",
          "--define_macro",
          "__edga_va_start(ap, last, ...)=__builtin_va_start(ap, last)"
        )

  def locate(excluded: Seq[Path] = Nil): Option[String] =
      sys.props.get("edga.path").orElse(sys.env.get("EDGA_PATH")).filter(p =>
          new File(p).canExecute
      )
          .orElse(
            EdgaRunner.locateInPath(
              EdgaRunner.pathEnvironment(),
              EdgaRunner.binaryName(EdgaRunner.onWindows),
              excluded
            )
          )

  /** Whether the host is Windows: the binary is `edga.exe` there, `edga` elsewhere. */
  def onWindows: Boolean = scala.util.Properties.isWin

  /** The binary's name on the host. */
  def binaryName(windows: Boolean): String = if windows then "edga.exe" else "edga"

  /** The directories to search for executables: `PATH`, else the variable spelled in another case
    * (`Path` on Windows, where a lookup in this map is not case-insensitive as `System.getenv` is).
    */
  def pathEnvironment(env: Map[String, String] = sys.env): String =
      env.get("PATH")
          .orElse(env.collectFirst { case (name, value) if name.equalsIgnoreCase("PATH") => value })
          .getOrElse("")

  /** The first directory on `path` (the PATH environment variable) holding the binary as a file
    * that runs, outside `excluded`. Only absolute directories are searched: a relative entry
    * depends on the working directory, which can be the project being scanned, and is skipped.
    * On Windows every file can run, and `canExecute` says yes for any of them, so only a regular
    * file named like the binary qualifies.
    */
  def locateInPath(path: String, name: String, excluded: Seq[Path] = Nil): Option[String] =
      path.split(File.pathSeparator).toSeq.filter(_.nonEmpty).flatMap { d =>
          Option(Paths.get(d)).filter(_.isAbsolute)
      }.map(d => new File(d.toFile, name))
          .find(f => f.isFile && f.canExecute)
          .map(_.getAbsolutePath)
          .filter(found =>
              val foundPath = Paths.get(found)
              val realFound = Try(foundPath.toRealPath()).getOrElse(foundPath)
              excluded.forall { root =>
                  val rootPath = root.toAbsolutePath.normalize
                  val realRoot = Try(rootPath.toRealPath()).getOrElse(rootPath)
                  !foundPath.startsWith(rootPath) && !realFound.startsWith(realRoot)
              }
          )

  /** The compiler the CDT frontend asks for its macros when no compilation database names one. */
  def hostIdentity(config: Config, language: SourceLanguage): Option[CompilerIdentity] =
    val std =
        if language != SourceLanguage.Cpp then Nil
        else
          val configured = Option(config.cppStandard).map(_.trim.toLowerCase)
              .filter(s => s.startsWith("c++") || s.startsWith("gnu++"))
          Seq(s"-std=${configured.getOrElse("c++17")}")
    if IncludeAutoDiscovery.gccAvailable() then
      IncludeAutoDiscovery.gccExecutable().map(CompilerIdentity(
        _,
        CompilerFamily.Gcc,
        language,
        std
      ))
    else if IncludeAutoDiscovery.clangAvailable() then
      IncludeAutoDiscovery.clangExecutable().map(
        CompilerIdentity(_, CompilerFamily.Clang, language, std)
      )
    else None

  /** glibc's `_Float128` is a type of the compiler's own from GCC 7 (G++ 13) on, and a typedef of
    * `long double` before. A front end built without float128 support - edga on aarch64 Linux,
    * where the front end's own floating point cannot use the x86-only quadmath library - has no
    * such type; on aarch64 `long double` is that binary128 type, so the name stands for it. Only
    * where the headers take the type as the compiler's: as a macro the typedef would read `typedef
    * long double long double`.
    */
  /** edga configurations built without float128: aarch64 Linux, x86_64 Linux on musl (no static
    * quadmath), and Windows (the MSVC host compiler has no quadmath). Either binary also runs
    * against glibc's headers.
    */
  private val ConfigurationsWithoutFloat128 =
      Set("linux-aarch64", "linux-x86_64-musl", "windows-x86_64", "windows-arm64")

  def float128Shim(edgaIdentity: String, macros: Map[String, String], cpp: Boolean): Seq[String] =
    val withoutFloat128 = edgaIdentity.linesIterator.exists(l =>
        l.startsWith("configuration ") &&
            l.split("\\s+").lift(1).exists(ConfigurationsWithoutFloat128.contains)
    )
    val compilersType = !macros.contains("__clang__") &&
        macros.get("__GNUC__").flatMap(_.trim.toIntOption).exists(g => g >= (if cpp then 13 else 7))
    if withoutFloat128 && compilersType then Seq("--define_macro", "_Float128=long double")
    else Seq.empty

  /** The front end's emulation of the compiler the macros came from. */
  def dialectOptions(macros: Map[String, String], cpp: Boolean): Seq[String] =
    val clang = clangVersion(macros)
    val gnu   = gnuVersion(macros)
    val msvc  = macros.get("_MSC_VER").flatMap(_.trim.toIntOption)
    if clang.isDefined then clangOptions(clang.get)
    else if gnu.isDefined then gnuOptions(gnu.get, cpp)
    else if msvc.isDefined then microsoftOptions(msvc.get)
    else Seq.empty

  private def clangVersion(macros: Map[String, String]): Option[Int] =
      versionOf(
        macros,
        Seq("__clang_major__", "__clang_minor__", "__clang_patchlevel__")
      )

  private def gnuVersion(macros: Map[String, String]): Option[Int] =
      versionOf(macros, Seq("__GNUC__", "__GNUC_MINOR__", "__GNUC_PATCHLEVEL__"))

  private def versionOf(macros: Map[String, String], keys: Seq[String]): Option[Int] =
    val parts = keys.map(k => macros.get(k).flatMap(_.trim.toIntOption))
    Option.when(parts.headOption.flatten.isDefined)(
      parts.zip(Seq(10000, 100, 1)).map((p, w) => p.getOrElse(0) * w).sum
    )

  private def clangOptions(version: Int): Seq[String] = Seq("--clang", s"--clang_version=$version")

  private def gnuOptions(version: Int, cpp: Boolean): Seq[String] =
      Seq(if cpp then "--g++" else "--gcc", s"--gnu_version=$version")

  private def microsoftOptions(version: Int): Seq[String] =
      Seq("--microsoft", s"--microsoft_version=$version")

  /** The dialect the driver table's entry gives the front end for the unit's compiler: clang
    * emulation for the clang-based toolchains, the front end's default for the compilers it has no
    * emulation of, and the macros' own reading where the entry leaves the dialect to them. The GNU
    * version clang reports (4.2.1) is not its feature level: the front end sets the one that
    * matches its clang emulation.
    */
  def dialectOptions(
    macros: Map[String, String],
    cpp: Boolean,
    entry: Option[Toolchains.Entry]
  ): Seq[String] =
      entry.flatMap { e =>
          e.edgDialect match
            case Toolchains.EdgDialect.Host => None
            case Toolchains.EdgDialect.Gnu =>
                Some(gnuVersion(macros).map(gnuOptions(_, cpp)).getOrElse(Seq.empty))
            case Toolchains.EdgDialect.Clang =>
                Some(clangVersion(macros).map(clangOptions).getOrElse(Seq("--clang")))
            case Toolchains.EdgDialect.Microsoft =>
                Some(macros.get("_MSC_VER").flatMap(_.trim.toIntOption).map(microsoftOptions)
                    .getOrElse(Seq("--microsoft")))
            case Toolchains.EdgDialect.None => Some(Seq.empty)
      }.getOrElse(dialectOptions(macros, cpp))
end EdgaRunner
