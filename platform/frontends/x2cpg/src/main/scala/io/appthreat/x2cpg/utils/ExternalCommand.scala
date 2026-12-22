package io.appthreat.x2cpg.utils

import io.shiftleft.utils.IOUtils
import java.io.File
import java.nio.file.{Path, Paths}
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import scala.sys.process.{Process, ProcessLogger}
import scala.util.{Failure, Success, Try}
import scala.jdk.CollectionConverters.*
import scala.util.control.NonFatal

object ExternalCommand:

  private val IS_WIN: Boolean =
      scala.util.Properties.isWin

  /** Added to the environment of every child process started here. On Windows the variable is
    * honoured by the child and by a `cmd.exe` the child starts, which then skip the working
    * directory when resolving a program named without a path. It does NOT affect the lookup this
    * process makes for the program it is about to start (the variable would have to be in this
    * JVM's own environment, which a running process cannot change); that lookup is kept safe by
    * resolving every program through [[ExecutableLookup]] before it is started. A variable of the
    * same name in a caller's `extraEnv` wins.
    */
  private def withHostEnv(
    command: Seq[String],
    extraEnv: Map[String, String]
  ): Map[String, String] =
      ExecutableLookup.environment(IS_WIN) ++ JavaScriptTool.environment(command) ++ extraEnv

  case class ExternalCommandResult(
    exitCode: Int,
    stdOut: Seq[String],
    stdErr: Seq[String],
    timedOut: Boolean = false
  ):
    def successOption: Option[Seq[String]] = exitCode match
      case 0 if !timedOut => Some(stdOut)
      case _              => None

    def toTry: Try[Seq[String]] = exitCode match
      case 0 if !timedOut => Success(stdOut)
      case nonZeroExitCode =>
          val allOutput = stdOut ++ stdErr
          val message =
              s"""Process exited with code $nonZeroExitCode. Output:
                       |${allOutput.mkString(System.lineSeparator())}
                       |""".stripMargin
          Failure(new RuntimeException(message))

  /** Runs `program` with `args` in `cwd`, with no shell: each argument reaches the program as it
    * is, whatever characters it holds. The program is resolved with [[ExecutableLookup.command]],
    * so a bare name comes from an absolute `PATH` directory and nothing under `excluded` is run.
    * The result is the output lines, or a failure whose message is the error output (all output
    * unless `separateStdErr`).
    */
  def runProgram(
    program: String,
    args: Seq[String],
    cwd: String,
    extraEnv: Map[String, String] = Map.empty,
    separateStdErr: Boolean = false,
    excluded: Seq[Path] = Nil
  ): Try[Seq[String]] =
      run(ExecutableLookup.command(program, args, excluded), cwd, extraEnv, separateStdErr)

  /** [[runProgram]] for a tool that may be a JavaScript file, such as the atom-parsetools commands:
    * it is resolved with [[JavaScriptTool.command]], which starts it with Node or Bun where the
    * operating system cannot start it as it is.
    */
  def runTool(
    program: String,
    args: Seq[String],
    cwd: String,
    extraEnv: Map[String, String] = Map.empty,
    separateStdErr: Boolean = false,
    excluded: Seq[Path] = Nil
  ): Try[Seq[String]] =
      run(JavaScriptTool.command(program, args, excluded), cwd, extraEnv, separateStdErr)

  private def run(
    resolved: Either[String, Seq[String]],
    cwd: String,
    extraEnv: Map[String, String],
    separateStdErr: Boolean
  ): Try[Seq[String]] =
      resolved match
        case Left(reason) => Failure(new IllegalArgumentException(reason))
        case Right(command) =>
            val stdOutOutput = new ConcurrentLinkedQueue[String]
            val stdErrOutput =
                if separateStdErr then new ConcurrentLinkedQueue[String] else stdOutOutput
            val processLogger = ProcessLogger(stdOutOutput.add, stdErrOutput.add)
            Try(
              Process(command, new java.io.File(cwd), withHostEnv(command, extraEnv).toList*)
                  .!(processLogger)
            ) match
              case Success(0) => Success(stdOutOutput.asScala.toSeq)
              case Success(_) =>
                  Failure(
                    new RuntimeException(stdErrOutput.asScala.mkString(System.lineSeparator()))
                  )
              case Failure(e) => Failure(e)
  end run

  /** Milliseconds `waitFor` grants a process started by [[runWithResult]] past its `timeoutMillis`
    * before the exit value is read with a fallback, after it was destroyed.
    */
  private val DESTROY_SETTLE_MS = 5000L

  /** Runs `command` as given, its first element an absolute path to the program (resolve a bare
    * name with [[ExecutableLookup]] first, or use [[runProgram]]). A program that is not named by
    * an absolute path is not started: the operating system would look a bare name up in this
    * process's working directory, often the scanned project, before `PATH`.
    */
  def runWithResult(
    command: Seq[String],
    cwd: String,
    mergeStdErrInStdOut: Boolean = false,
    extraEnv: Map[String, String] = Map.empty,
    timeoutMillis: Long = -1L
  ): ExternalCommandResult =
    if !command.headOption.exists(p => Try(Paths.get(p).isAbsolute).getOrElse(false)) then
      return ExternalCommandResult(
        1,
        Seq.empty,
        Seq(
          s"'${command.headOption.getOrElse("")}' is not an absolute path; programs are " +
              "resolved before they are started"
        )
      )
    val builder = new ProcessBuilder()
        .command(command.toArray*)
        .directory(new File(cwd))
        .redirectErrorStream(mergeStdErrInStdOut)
    builder.environment().putAll(withHostEnv(command, extraEnv).asJava)

    val stdOutFile = File.createTempFile("x2cpg", "stdout")
    val stdErrFile = Option.when(!mergeStdErrInStdOut)(File.createTempFile("x2cpg", "stderr"))

    try
      builder.redirectOutput(stdOutFile)
      stdErrFile.foreach(f => builder.redirectError(f))

      val process = builder.start()
      // A caller that passes no timeout keeps the historic wait-forever behaviour;
      // a caller that passes one gets the process destroyed on expiry rather than
      // an abandoned thread holding a live child (a wedged generator would
      // otherwise outlive the probe that started it).
      val timedOut =
          if timeoutMillis > 0 then !process.waitFor(timeoutMillis, TimeUnit.MILLISECONDS)
          else
            process.waitFor()
            false
      if timedOut then
        // Its children first: a launcher (`cmd /c`, node running php) dies alone otherwise and
        // leaves them running.
        process.descendants().forEach(child => child.destroyForcibly())
        process.destroyForcibly()
        // Give the OS a moment to reap it before reading the exit value.
        process.waitFor(DESTROY_SETTLE_MS, TimeUnit.MILLISECONDS)
      val returnValue = Try(process.exitValue()).getOrElse(1)

      val stdOut = IOUtils.readLinesInFile(stdOutFile.toPath)
      val stdErr = stdErrFile.map(f => IOUtils.readLinesInFile(f.toPath)).getOrElse(Seq.empty)
      ExternalCommandResult(returnValue, stdOut, stdErr, timedOut)
    catch
      case NonFatal(exception) =>
          ExternalCommandResult(1, Seq.empty, stdErr = Seq(exception.getMessage))
    finally
      stdOutFile.delete()
      stdErrFile.foreach(_.delete())
    end try
  end runWithResult

  /** Finds the absolute path to the executable directory (e.g. `/path/to/javasrc2cpg/bin`). Based
    * on the package path of a loaded classfile based on some (potentially flakey?) filename
    * heuristics. Context: we want to be able to invoke the x2cpg frontends from any directory, not
    * just their install directory, and then invoke other executables, like astgen, php-parser et
    * al.
    */
  def executableDir(packagePath: Path): Path =
    val packagePathAbsolute = packagePath.toAbsolutePath
    val fixedDir =
        if packagePathAbsolute.toString.contains("lib") then
          var dir = packagePathAbsolute
          while dir.toString.contains("lib") do
            dir = dir.getParent
          dir
        else if packagePathAbsolute.toString.contains("target") then
          var dir = packagePathAbsolute
          while dir.toString.contains("target") do
            dir = dir.getParent
          dir
        else
          Paths.get(".")

    fixedDir.resolve("bin/").toAbsolutePath
end ExternalCommand
