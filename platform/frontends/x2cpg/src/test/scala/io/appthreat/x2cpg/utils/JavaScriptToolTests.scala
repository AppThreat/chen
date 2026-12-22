package io.appthreat.x2cpg.utils

import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import scala.util.Try

/** Every program looked up here is a file the test writes into its own directory, and the `PATH` is
  * passed in, so what the host has installed does not matter.
  */
class JavaScriptToolTests extends AnyWordSpec with Matchers:

  private val NodeScript = "#!/usr/bin/env node\nconsole.log(1);\n"
  private val Executable = "\u007fELF\u0002\u0001\u0001\u0000"

  private def file(directory: Path, name: String, content: String = "#!/bin/sh\n"): Path =
    val path = directory.resolve(name)
    Files.createDirectories(path.getParent)
    Files.write(path, content.getBytes(StandardCharsets.ISO_8859_1))
    path.toFile.setExecutable(true)
    path

  private def withDirectory(test: Path => Unit): Unit =
    val directory = Files.createTempDirectory("javascript-tool-").toRealPath()
    try test(directory)
    finally FileUtil.delete(directory, swallowIoExceptions = true)

  private def bun(path: Path): Seq[String] =
      path.toString +: JavaScriptTool.bunFlags(windows = false)

  "a JavaScript file" should {
      "run under node when node and bun are installed" in withDirectory { dir =>
        val node = file(dir, "bin/node")
        file(dir, "bin/bun")
        val script = file(dir, "tools/astgen.js", NodeScript)
        JavaScriptTool.runScript(script, Seq("-v"), Nil, s"${dir.resolve("bin")}", false) shouldBe
            Right(Seq(node.toString, script.toString, "-v"))
      }

      "run under bun, kept from the working directory's settings, when only bun is installed" in
          withDirectory { dir =>
            val runtime = file(dir, "bin/bun")
            val script  = file(dir, "tools/astgen.js", NodeScript)
            val command =
                JavaScriptTool.runScript(script, Seq("-v"), Nil, s"${dir.resolve("bin")}", false)
            command shouldBe Right(bun(runtime) ++ Seq(script.toString, "-v"))
            JavaScriptTool.environment(command.toOption.get, Map.empty, windows = false) shouldBe
                Map("BUN_OPTIONS" -> "--no-env-file --no-install --config=/dev/null")
            JavaScriptTool.environment(
              command.toOption.get,
              Map("BUN_OPTIONS" -> "--smol"),
              windows = false
            ) shouldBe
                Map("BUN_OPTIONS" -> "--smol --no-env-file --no-install --config=/dev/null")
          }

      "be refused when neither is installed" in withDirectory { dir =>
        val script = file(dir, "tools/astgen.js", NodeScript)
        JavaScriptTool.runScript(script, Nil, Nil, s"${dir.resolve("bin")}", false) shouldBe
            a[Left[?, ?]]
      }

      "be refused inside the scanned project, as is a runtime there" in withDirectory { dir =>
        file(dir, "project/bin/node")
        val inside  = file(dir, "project/astgen.js", NodeScript)
        val outside = file(dir, "tools/astgen.js", NodeScript)
        val project = Seq(dir.resolve("project"))
        val path    = s"${dir.resolve("project/bin")}"
        file(dir, "bin/bun")
        JavaScriptTool.runScript(inside, Nil, project, s"${dir.resolve("bin")}", false) shouldBe
            a[Left[?, ?]]
        JavaScriptTool.runScript(outside, Nil, project, path, false) shouldBe a[Left[?, ?]]
      }
  }

  "a tool found on the PATH" should {
      "start an executable directly, whatever runtimes are installed" in withDirectory { dir =>
        val tool = file(dir, "bin/rbastgen", Executable)
        JavaScriptTool.command("rbastgen", Seq("-h"), Nil, s"${dir.resolve("bin")}", false) shouldBe
            Right(Seq(tool.toString, "-h"))
      }

      "start a script through its shebang when node is installed" in withDirectory { dir =>
        file(dir, "bin/node")
        val tool = file(dir, "bin/astgen", NodeScript)
        JavaScriptTool.command("astgen", Nil, Nil, s"${dir.resolve("bin")}", false) shouldBe
            Right(Seq(tool.toString))
      }

      "run a script under bun when node is not installed" in withDirectory { dir =>
        val runtime = file(dir, "bin/bun")
        val tool    = file(dir, "bin/astgen", NodeScript)
        JavaScriptTool.command("astgen", Nil, Nil, s"${dir.resolve("bin")}", false) shouldBe
            Right(bun(runtime) :+ tool.toString)
      }

      "follow an npm link to its script, but keep the name of a link to an executable" in
          withDirectory { dir =>
            val runtime = file(dir, "bin/bun")
            val script  = file(dir, "package/astgen.js", NodeScript)
            val binary  = file(dir, "package/atom-parsetools", Executable)
            val links = Try {
                Files.createSymbolicLink(dir.resolve("bin/astgen"), script)
                Files.createSymbolicLink(dir.resolve("bin/rbastgen"), binary)
            }
            if links.isFailure then cancel("symbolic links cannot be created here")
            val path = s"${dir.resolve("bin")}"
            JavaScriptTool.command("astgen", Nil, Nil, path, false) shouldBe
                Right(bun(runtime) :+ script.toString)
            JavaScriptTool.command("rbastgen", Nil, Nil, path, false) shouldBe
                Right(Seq(dir.resolve("bin/rbastgen").toString))
          }

      "not be taken from the scanned project" in withDirectory { dir =>
        file(dir, "project/bin/astgen", Executable)
        JavaScriptTool.command(
          "astgen",
          Nil,
          Seq(dir.resolve("project")),
          s"${dir.resolve("project/bin")}",
          false
        ) shouldBe a[Left[?, ?]]
      }
  }

  "on Windows" should {
      "start an .exe directly, with no command interpreter" in withDirectory { dir =>
        val tool = file(dir, "bin/astgen.exe", "MZ")
        JavaScriptTool.command("astgen", Seq("-h"), Nil, s"${dir.resolve("bin")}", true) shouldBe
            Right(Seq(tool.toString, "-h"))
      }

      "run the package script of an npm shim under bun.exe when node is not installed" in
          withDirectory { dir =>
            val runtime = file(dir, "bin/bun.exe", "MZ")
            file(dir, "prefix/astgen.cmd", "@node astgen.js\r\n")
            val script = file(
              dir,
              "prefix/node_modules/@appthreat/atom-parsetools/astgen.js",
              NodeScript
            )
            val path =
                Seq(dir.resolve("prefix"), dir.resolve("bin")).mkString(java.io.File.pathSeparator)
            JavaScriptTool.command("astgen", Nil, Nil, path, true) shouldBe
                Right((runtime.toString +: JavaScriptTool.bunFlags(true)) :+ script.toString)
          }

      "keep the shim, through cmd.exe, when node is installed" in withDirectory { dir =>
        file(dir, "bin/node.exe", "MZ")
        val shim = file(dir, "bin/astgen.cmd", "@node astgen.js\r\n")
        val path = s"${dir.resolve("bin")}"
        JavaScriptTool.command("astgen", Nil, Nil, path, true) shouldBe
            Right(ExecutableLookup.commandLine(shim, Nil, windows = true))
        JavaScriptTool.command("astgen", Seq("a&b"), Nil, path, true) shouldBe a[Left[?, ?]]
      }
  }
end JavaScriptToolTests
