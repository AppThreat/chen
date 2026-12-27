package io.appthreat.ruby2atom.testfixtures

import better.files.File
import io.appthreat.x2cpg.utils.ExternalCommand
import org.scalatest.Assertions

/** For tests that run the installed `rbastgen` instead of reading committed output of it. */
object RbAstGenProgram extends Assertions:

  /** True when rbastgen really parses: it answers `--version` even without the Ruby 3.4+ it runs
    * on, and then exits 0 having written nothing, so the check parses a one-line file.
    */
  private lazy val available: Boolean =
    val probe = File.newTemporaryDirectory("rbastgen-probe")
    try
      ((probe / "src").createDirectoryIfNotExists() / "a.rb").writeText("x = 1\n")
      val out = probe / "out"
      ExternalCommand
          .runProgram(
            "rbastgen",
            Seq("-i", (probe / "src").pathAsString, "-o", out.pathAsString),
            probe.toString
          )
          .isSuccess && out.exists && out.list.exists(_.name.endsWith(".json"))
    finally probe.delete(swallowIOExceptions = true)

  def assumeAvailable(): Unit =
      if !available then
        cancel("rbastgen 2.x is not on PATH or cannot run (it needs Ruby 3.4+)")
end RbAstGenProgram
