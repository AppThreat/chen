package io.appthreat.x2cpg.utils

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths}
import scala.util.{Try, Using}

/** Starts a tool that may be a JavaScript file, such as `astgen`, `rbastgen` or `phpastgen`.
  *
  * A JavaScript file runs under `node` when it is installed and under `bun` otherwise, both found
  * with [[ExecutableLookup]], so by absolute path and never from inside the scanned project. Node
  * is the first choice. A tool that is not a JavaScript file, such as a standalone executable, is
  * started as [[ExecutableLookup.command]] says.
  *
  * Bun reads `bunfig.toml` and `.env` from its working directory, which is often the scanned
  * project: a `preload` there would run the project's code. Bun is therefore always started with
  * [[bunFlags]], and the same flags are put in `BUN_OPTIONS` (see [[environment]]) for the Bun
  * processes a tool starts itself.
  */
object JavaScriptTool:

  private val ScriptSuffixes = Seq(".js", ".mjs", ".cjs")

  private val NoEnvFile = "--no-env-file"

  /** Keeps Bun from reading the working directory's `bunfig.toml` and `.env`, and from installing a
    * missing package from the registry.
    */
  def bunFlags(windows: Boolean = scala.util.Properties.isWin): Seq[String] =
      Seq(NoEnvFile, "--no-install", s"--config=${if windows then "NUL" else "/dev/null"}")

  /** Whether `path` names a JavaScript file by its suffix. */
  def isScriptName(path: String): Boolean =
      ScriptSuffixes.exists(path.toLowerCase.endsWith)

  /** `node`, else `bun`, from the absolute `PATH` directories outside `excluded`. */
  def runtime(
    excluded: Seq[Path] = Nil,
    pathEnvironment: String = ExecutableLookup.currentPath(),
    windows: Boolean = scala.util.Properties.isWin
  ): Option[Path] =
      ExecutableLookup.find("node", excluded, pathEnvironment, windows)
          .orElse(ExecutableLookup.find("bun", excluded, pathEnvironment, windows))

  /** The environment a process started with `command` needs beyond the caller's: `BUN_OPTIONS` with
    * [[bunFlags]] when `command` starts Bun through this object, nothing otherwise. Options the
    * operator already set are kept.
    */
  def environment(
    command: Seq[String],
    env: Map[String, String] = sys.env,
    windows: Boolean = scala.util.Properties.isWin
  ): Map[String, String] =
      if !command.contains(NoEnvFile) then Map.empty
      else
        val options = env.get("BUN_OPTIONS").filter(_.trim.nonEmpty).toSeq ++ bunFlags(windows)
        Map("BUN_OPTIONS" -> options.mkString(" "))

  /** The argument vector that runs the JavaScript file `script` with `args` under [[runtime]], or
    * why it cannot be run. A script inside `excluded` is refused.
    */
  def runScript(
    script: Path,
    args: Seq[String],
    excluded: Seq[Path] = Nil,
    pathEnvironment: String = ExecutableLookup.currentPath(),
    windows: Boolean = scala.util.Properties.isWin
  ): Either[String, Seq[String]] =
    val file = script.toAbsolutePath.normalize
    if excluded.nonEmpty && !ExecutableLookup.isOutside(file, excluded) then
      Left(s"'$script' was not found, or lies inside the scanned project")
    else
      runtime(excluded, pathEnvironment, windows) match
        case None =>
            Left(
              s"'$script' is a JavaScript file, and neither node nor bun was found in the PATH " +
                  "directories outside the scanned project"
            )
        case Some(interpreter) =>
            val flags = if baseName(interpreter) == "bun" then bunFlags(windows) else Nil
            ExecutableLookup.command(
              interpreter.toString,
              flags ++ (file.toString +: args),
              excluded,
              pathEnvironment,
              windows
            )
  end runScript

  /** The argument vector that starts the tool `program` (a bare name or a path) with `args`, or why
    * it cannot be started. [[ExecutableLookup.command]] finds the program; it is run through
    * [[runScript]] instead where the operating system cannot start it as it is:
    *
    *   - a JavaScript file, or a link to one, when Node is not installed, on Windows, or when it is
    *     not executable. With Node installed, an executable script elsewhere is started through its
    *     shebang;
    *   - a script whose shebang names Bun, which would otherwise start without [[bunFlags]];
    *   - a Windows npm `.cmd` or `.bat` shim when Node is not installed and the package's script is
    *     beside it, as the shim can only call `node`.
    */
  def command(
    program: String,
    args: Seq[String],
    excluded: Seq[Path] = Nil,
    pathEnvironment: String = ExecutableLookup.currentPath(),
    windows: Boolean = scala.util.Properties.isWin
  ): Either[String, Seq[String]] =
    def asItIs = ExecutableLookup.command(program, args, excluded, pathEnvironment, windows)
    def hasNode =
        ExecutableLookup.find("node", excluded, pathEnvironment, windows).isDefined
    ExecutableLookup.resolve(program, excluded, pathEnvironment, windows) match
      case None => asItIs
      case Some(tool) if windows && ExecutableLookup.isBatchFile(tool) =>
          packageScript(tool).filterNot(_ => hasNode) match
            case Some(script) => runScript(script, args, excluded, pathEnvironment, windows)
            case None         => asItIs
      case Some(tool) =>
          scriptOf(tool) match
            case Some(script)
                if windows || !Files.isExecutable(tool) || shebang(tool).exists(
                  _.contains("bun")
                ) ||
                    !hasNode =>
                runScript(script, args, excluded, pathEnvironment, windows)
            case _ => asItIs
  end command

  /** The package script an npm shim stands for, `<name>.js` of `@appthreat/atom-parsetools`.
    *
    * A project shim `<node_modules>/.bin/<name>.cmd` puts the package at
    * `<node_modules>/@appthreat/atom-parsetools`; a global-prefix shim `<prefix>/<name>.cmd` puts
    * it at `<prefix>/node_modules/@appthreat/atom-parsetools`.
    */
  def packageScript(shim: Path): Option[Path] =
    val name = baseName(shim) + ".js"
    Option(shim.toAbsolutePath.getParent).flatMap { directory =>
      val roots =
          Option(directory.getParent).toSeq :+ directory.resolve("node_modules")
      roots
          .map(_.resolve("@appthreat").resolve("atom-parsetools").resolve(name))
          .find(Files.isRegularFile(_))
    }

  private def baseName(file: Path): String =
    val name = file.getFileName.toString.toLowerCase
    name.lastIndexOf('.') match
      case -1  => name
      case dot => name.substring(0, dot)

  /** The JavaScript file `tool` is: by its name, by the name of the file a link leads to, or by a
    * shebang that names `node` or `bun`.
    */
  private def scriptOf(tool: Path): Option[Path] =
      if isScriptName(tool.toString) then Some(tool)
      else
        val real = Try(tool.toRealPath()).getOrElse(tool)
        if isScriptName(real.toString) then Some(real)
        else
          Option.when(shebang(tool).exists(line => line.contains("node") || line.contains("bun")))(
            real
          )

  /** The first line of `file` without its `#!`, when it starts with one. */
  private def shebang(file: Path): Option[String] =
      Using(Files.newInputStream(file)) { in =>
          new String(in.readNBytes(256), StandardCharsets.ISO_8859_1)
      }.toOption.filter(_.startsWith("#!")).map(_.drop(2).takeWhile(_ != '\n'))
end JavaScriptTool
