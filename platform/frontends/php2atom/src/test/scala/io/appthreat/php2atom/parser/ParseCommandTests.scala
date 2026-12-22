package io.appthreat.php2atom.parser

import io.appthreat.php2atom.Config
import io.appthreat.x2cpg.utils.{ExecutableLookup, FileUtil, JavaScriptTool}
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import scala.util.Try

/** Every program looked up here is a file the test writes into its own directory, and the `PATH` is
  * passed in, so what the host has installed does not matter.
  */
class ParseCommandTests extends AnyWordSpec with Matchers:

  private val Flags      = Seq("--with-recovery", "--resolve-names", "-P", "--json-dump")
  private val NodeScript = "#!/usr/bin/env node\n"
  private val PhpScript  = "#!/usr/bin/env php\n<?php\n"
  private val Elf        = "\u007fELF\u0002\u0001\u0001\u0000"
  private val MachO      = "\u00cf\u00fa\u00ed\u00fe\u000c\u0000\u0000\u0001"
  private val Source     = "/project/a.php"

  private def file(directory: Path, name: String, content: String = "#!/bin/sh\n"): Path =
    val path = directory.resolve(name)
    Files.createDirectories(path.getParent)
    Files.write(path, content.getBytes(StandardCharsets.ISO_8859_1))
    path.toFile.setExecutable(true)
    path

  private def withDirectory(test: Path => Unit): Unit =
    val directory = Files.createTempDirectory("php-parse-command-").toRealPath()
    try test(directory)
    finally FileUtil.delete(directory, swallowIoExceptions = true)

  private def parser(
    parserPath: String,
    pathDirectory: Path,
    excluded: Seq[Path] = Nil,
    windows: Boolean = false
  ): PhpParser =
      PhpParser.fromPaths(
        parserPath,
        "/opt/php.ini",
        excluded = excluded,
        pathEnvironment = pathDirectory.toString,
        windows = windows
      )

  private def command(
    parserPath: String,
    pathDirectory: Path,
    excluded: Seq[Path] = Nil,
    windows: Boolean = false
  ): Option[Seq[String]] =
      parser(parserPath, pathDirectory, excluded, windows).phpParseCommand(Source)

  private def parsing(head: String*): Option[Seq[String]] = Some(head ++ Flags :+ Source)

  private def underPhp(parserPath: String): Option[Seq[String]] =
      parsing("php", "--php-ini", "/opt/php.ini", parserPath)

  "the per-file parse command" should {
      "pass a file name with shell syntax as one argument" in withDirectory { dir =>
        val name   = "/project/a$(touch marker);b`id`'c'.php"
        val node   = file(dir, "bin/node")
        val script = file(dir, "tools/phpastgen.js", NodeScript)
        parser("/opt/php-parse", dir).phpParseCommand(name) shouldBe
            Some(Seq("php", "--php-ini", "/opt/php.ini", "/opt/php-parse") ++ Flags :+ name)
        parser(script.toString, dir.resolve("bin")).phpParseCommand(name) shouldBe
            Some(Seq(node.toString, script.toString) ++ Flags :+ name)
      }
  }

  "a JavaScript generator" should {
      "run under node when it is installed" in withDirectory { dir =>
        val node = file(dir, "bin/node")
        file(dir, "bin/bun")
        val script = file(dir, "tools/phpastgen.js", NodeScript)
        command(script.toString, dir.resolve("bin")) shouldBe
            parsing(node.toString, script.toString)
      }

      "run under bun when only bun is installed" in withDirectory { dir =>
        val bun    = file(dir, "bin/bun")
        val script = file(dir, "tools/phpastgen.js", NodeScript)
        command(script.toString, dir.resolve("bin")) shouldBe parsing(
          (bun.toString +: JavaScriptTool.bunFlags(false)) :+ script.toString*
        )
      }

      "not be started when neither is installed" in withDirectory { dir =>
        val script = file(dir, "tools/phpastgen.js", NodeScript)
        command(script.toString, dir.resolve("bin")) shouldBe None
      }

      "run under a runtime when it is an npm link called phpastgen" in withDirectory { dir =>
        val bun    = file(dir, "bin/bun")
        val script = file(dir, "package/phpastgen.js", NodeScript)
        val link   = dir.resolve("bin/phpastgen")
        if Try(Files.createSymbolicLink(link, script)).isFailure then
          cancel("symbolic links cannot be created here")
        val expected = parsing(
          (bun.toString +: JavaScriptTool.bunFlags(false)) :+ script.toString*
        )
        command(link.toString, dir.resolve("bin")) shouldBe expected
        command("phpastgen", dir.resolve("bin")) shouldBe expected
      }
  }

  "a phpastgen executable" should {
      "be started directly when given by path" in withDirectory { dir =>
        for (name, content) <- Seq("elf/phpastgen" -> Elf, "macho/phpastgen" -> MachO) do
          val tool = file(dir, name, content)
          command(tool.toString, dir.resolve("bin")) shouldBe parsing(tool.toString)
        val wrapper = file(dir, "sh/phpastgen", "#!/bin/sh\nexec /opt/generator \"$@\"\n")
        command(wrapper.toString, dir.resolve("bin")) shouldBe parsing(wrapper.toString)
      }

      "be found on the PATH when given by name" in withDirectory { dir =>
        val tool = file(dir, "bin/phpastgen", Elf)
        command("phpastgen", dir.resolve("bin")) shouldBe parsing(tool.toString)
        command("phpastgen", dir.resolve("empty")) shouldBe None
      }

      "keep its name when it is a link to an executable with several commands" in withDirectory {
          dir =>
            val binary = file(dir, "package/atom-parsetools", Elf)
            val link   = dir.resolve("package/phpastgen")
            if Try(Files.createSymbolicLink(link, binary)).isFailure then
              cancel("symbolic links cannot be created here")
            command(link.toString, dir.resolve("bin")) shouldBe parsing(link.toString)
            PhpParser.getParser(
              Config(phpParserBin = Some(link.toString)).withInputPath(
                dir.resolve("project").toString
              )
            ).get.phpParseCommand(Source) shouldBe parsing(link.toString)
      }
  }

  "a PHP script" should {
      "still run under php, whatever it is called" in withDirectory { dir =>
        for name <- Seq("php-parse", "phpastgen") do
          val script = file(dir, s"vendor/bin/$name", PhpScript)
          command(script.toString, dir) shouldBe underPhp(script.toString)
        val bare = file(dir, "bare/phpastgen", "<?php\n")
        command(bare.toString, dir) shouldBe underPhp(bare.toString)
        val other = file(dir, "other/generator", Elf)
        command(other.toString, dir) shouldBe underPhp(other.toString)
      }
  }

  "on Windows" should {
      "start a phpastgen.exe directly, by path and by name" in withDirectory { dir =>
        val tool = file(dir, "bin/phpastgen.exe", "MZ\u0090\u0000")
        for name <- Seq(tool.toString, "phpastgen", "PHPASTGEN.EXE") do
          command(name, dir.resolve("bin"), windows = true) shouldBe parsing(tool.toString)
        parser("phpastgen", dir.resolve("bin"), windows = true)
            .phpParseCommand("/project/a&b.php") should not be empty
      }

      "run the script beside a shim under bun, and refuse cmd characters without it" in
          withDirectory { dir =>
            val bun = file(dir, "bin/bun.exe", "MZ")
            file(dir, "bin/phpastgen.cmd", "@node phpastgen.js\r\n")
            val script = file(
              dir,
              "bin/node_modules/@appthreat/atom-parsetools/phpastgen.js",
              NodeScript
            )
            command("phpastgen", dir.resolve("bin"), windows = true) shouldBe parsing(
              (bun.toString +: JavaScriptTool.bunFlags(true)) :+ script.toString*
            )

            val shim = file(dir, "shim/phpastgen.cmd", "@node phpastgen.js\r\n")
            command("phpastgen", dir.resolve("shim"), windows = true) shouldBe parsing(
              ExecutableLookup.commandLine(shim, Nil, windows = true)*
            )
            parser("phpastgen", dir.resolve("shim"), windows = true)
                .phpParseCommand("/project/a&b.php") shouldBe None
          }
  }

  "nothing inside the scanned project" should {
      "be started" in withDirectory { dir =>
        val project = Seq(dir.resolve("project"))
        val binary  = file(dir, "project/bin/phpastgen", Elf)
        val script  = file(dir, "project/phpastgen.js", NodeScript)
        file(dir, "bin/node")
        command(binary.toString, dir.resolve("bin"), project) shouldBe None
        command(script.toString, dir.resolve("bin"), project) shouldBe None
        command("phpastgen", dir.resolve("project/bin"), project) shouldBe None

        val outside = file(dir, "tools/phpastgen.js", NodeScript)
        file(dir, "project/runtime/node")
        command(outside.toString, dir.resolve("project/runtime"), project) shouldBe None
      }
  }
end ParseCommandTests
