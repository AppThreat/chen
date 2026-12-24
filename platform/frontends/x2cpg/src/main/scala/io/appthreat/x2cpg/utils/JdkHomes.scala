package io.appthreat.x2cpg.utils

import java.io.File as JFile
import java.nio.file.{Files, Path, Paths}
import java.util.Locale
import scala.jdk.CollectionConverters.*
import scala.util.{Try, Using}

/** Where the JDKs of a machine are. A native image has no JDK of its own, so the frontends that
  * need the classes of one look for an installed JDK.
  */
object JdkHomes:

  /** Environment variables that may name a JDK home, in order of preference. */
  val EnvVars: List[String] = List("ATOM_JAVA_HOME", "JAVA_HOME", "JDK_HOME")

  /** Directories that may be JDK homes, most specific first. Except for the one in `explicit`, a
    * home in one of the `excluded` directories, such as the scanned project, is left out.
    */
  def candidates(
    explicit: Option[String],
    env: Map[String, String] = sys.env,
    props: Map[String, String] = sys.props.toMap,
    wellKnownRoots: List[Path] = defaultWellKnownRoots,
    excluded: Seq[Path] = Nil
  ): List[Path] =
    val fromConfig = explicit.toList.flatMap(toPath)
    val fromEnv    = EnvVars.flatMap(env.get).flatMap(toPath)
    // A native image has no java.home unless one is passed with -Djava.home.
    val fromProps = props.get("java.home").toList.flatMap(toPath)
    // The variable is `Path` on Windows.
    val pathEnv   = env.get("PATH").orElse(env.find(_._1.equalsIgnoreCase("PATH")).map(_._2))
    val fromPath  = pathEnv.toList.flatMap(javaHomesOnPath)
    val installed = wellKnownRoots.flatMap(installedHomes)
    val found = (fromEnv ++ fromProps ++ fromPath ++ installed).filter(home =>
        excluded.isEmpty || ExecutableLookup.isOutside(home, excluded)
    )
    (fromConfig ++ found).distinct

  private def toPath(s: String): Option[Path] =
      Option(s).map(_.trim).filter(_.nonEmpty).flatMap(p => Try(Paths.get(p)).toOption)

  /** The homes of the `java` executables on PATH, following symlinks (`/usr/bin/java` ->
    * `/usr/lib/jvm/x/bin/java`). A JDK 8 `jre/bin/java` maps to the JDK above it.
    */
  private def javaHomesOnPath(pathEnv: String): List[Path] =
    val exe = if isWindows then List("java.exe") else List("java")
    ExecutableLookup.absolutePathDirectories(pathEnv).toList.flatMap { dir =>
        exe.map(dir.resolve).filter(Files.isExecutable).flatMap { java =>
            Try(java.toRealPath()).toOption.flatMap(real => Option(real.getParent))
                .flatMap(bin => Option(bin.getParent))
                .toList
                .flatMap { home =>
                    if home.getFileName != null && home.getFileName.toString == "jre" then
                      Option(home.getParent).toList :+ home
                    else List(home)
                }
        }
    }

  /** The JDK homes directly under a well-known installation root, newest first. */
  private def installedHomes(root: Path): List[Path] =
      if !Files.isDirectory(root) then Nil
      else
        Try(Using.resource(Files.list(root))(_.iterator().asScala.toList)).getOrElse(Nil)
            .flatMap { dir =>
              // macOS bundles keep the home in Contents/Home.
              val macHome = dir.resolve("Contents").resolve("Home")
              if Files.isDirectory(macHome) then Some(macHome)
              else if Files.isDirectory(dir) then Some(dir)
              else None
            }
            .sortBy(home => javaVersion(home))(using Ordering[Int].reverse)

  /** The feature version of a JDK home from its `release` file, or 0 when unknown. */
  def javaVersion(home: Path): Int =
      Try {
          Using.resource(scala.io.Source.fromFile(home.resolve("release").toFile)) { src =>
              src.getLines()
                  .collectFirst {
                      case line if line.startsWith("JAVA_VERSION=") =>
                          line.stripPrefix("JAVA_VERSION=").replace("\"", "")
                  }
                  .map(featureVersion)
                  .getOrElse(0)
          }
      }.getOrElse(0)

  /** `1.8.0_412` -> 8, `21.0.7` -> 21, `26-ea` -> 26. */
  def featureVersion(version: String): Int =
    val parts = version.takeWhile(c => c.isDigit || c == '.').split('.').filter(_.nonEmpty)
    parts.headOption.flatMap(_.toIntOption) match
      case Some(1) => parts.lift(1).flatMap(_.toIntOption).getOrElse(0)
      case Some(v) => v
      case None    => 0

  private def isWindows: Boolean =
      sys.props.getOrElse("os.name", "").toLowerCase(Locale.ROOT).contains("win")

  /** Where JDKs are commonly installed, for when no environment variable or PATH entry names one.
    */
  def defaultWellKnownRoots: List[Path] =
    val home = sys.props.get("user.home").toList
    val roots =
        if isWindows then
          List("Java", "Eclipse Adoptium", "Microsoft", "Zulu", "Amazon Corretto", "BellSoft")
              .flatMap(vendor =>
                  sys.env.get("ProgramFiles").toList.map(pf => s"$pf${JFile.separator}$vendor")
              )
        else
          List(
            "/Library/Java/JavaVirtualMachines",
            "/usr/lib/jvm",
            "/usr/java",
            "/opt/java"
          ) ++ home.flatMap(h =>
              List(
                s"$h/Library/Java/JavaVirtualMachines",
                s"$h/.sdkman/candidates/java",
                s"$h/.jdks"
              )
          )
    roots.flatMap(toPath)
  end defaultWellKnownRoots
end JdkHomes
