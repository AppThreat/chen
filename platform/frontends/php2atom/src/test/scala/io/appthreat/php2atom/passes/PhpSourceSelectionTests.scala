package io.appthreat.php2atom.passes

import better.files.File
import io.appthreat.php2atom.Config
import io.appthreat.php2atom.parser.PhpParser
import io.appthreat.x2cpg.ValidationMode
import io.appthreat.x2cpg.X2Cpg.newEmptyCpg
import io.appthreat.x2cpg.parse.ParseReporter
import io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.nio.file.attribute.PosixFilePermissions
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** atom#458: the pass parses every file PHP would run, whatever it is called, and nothing else.
  * Which files are chosen needs no PHP; only the last test runs the real parser.
  */
class PhpSourceSelectionTests extends AnyWordSpec with Matchers:

  private val Php = "<?php\nfunction f() {}\n"

  private def write(root: File, path: String, content: String): File =
    val file = root / path
    file.parent.createDirectoryIfNotExists(createParents = true)
    file.writeText(content)

  private def selected(input: File, config: Config = Config()): List[String] =
    val cpg = newEmptyCpg()
    try
      val pass = new AstCreationPass(
        config.withInputPath(input.pathAsString),
        cpg,
        PhpParser.fromPaths("unused", "unused")
      )(using ValidationMode.Disabled)
      val root = if input.isDirectory then input else input.parent
      pass.generateParts().toList
          .map(p => root.path.relativize(File(p).path).toString.replace('\\', '/'))
          .sorted
    finally cpg.close()

  private def inProject[T](files: (String, String)*)(test: File => T): T =
      File.temporaryDirectory("php-select-").apply { root =>
        files.foreach((path, content) => write(root, path, content))
        test(root)
      }

  "the files the pass parses" should {

      "include every PHP extension by name alone, in any case" in {
          val names = List("php", "phtml", "pht", "php3", "php4", "php5", "php7", "php8", "phps")
              .map(extension => s"a.$extension") ++ List("B.PHP", "c.Phtml")
          inProject(names.map(_ -> "no tag here")*) { root =>
              selected(root) shouldBe names.sorted
          }
      }

      "include .inc, .ctp and Drupal files that hold an open tag" in {
          val names = List("ctp", "engine", "inc", "install", "module", "profile", "theme")
              .map(extension => s"a.$extension")
          inProject(
            (names.map(_ -> Php) ++ List(
              "B.INC"      -> "<?PHP\n",
              "echo.inc"   -> "<p><?= $title ?></p>\n",
              "html.inc"   -> ("x" * 60000 + "<?php\n"),
              "c.inc"      -> "#define LIMIT 4\nstatic int t[LIMIT];\n",
              "far.inc"    -> ("x" * 65536 + "<?php\n"),
              "empty.inc"  -> "",
              "other.conf" -> Php
            ))*
          ) { root =>
              selected(root) shouldBe (names ++ List("B.INC", "echo.inc", "html.inc")).sorted
          }
      }

      "include an extensionless script, and no file that only shows PHP" in {
          inProject(
            "bin/console"  -> "#!/usr/bin/env php\n<?php\n",
            "bin/versions" -> "#!/usr/local/bin/php8.3 -q\n",
            "bin/env"      -> "#!/usr/bin/env -S php -d memory_limit=-1\r\n",
            "bom"          -> "\ufeff#!/usr/bin/php\n",
            "tagged"       -> "\ufeff\n  <?php\n",
            "short"        -> "<?= 1 ?>\n",
            "bin/shell"    -> "#!/bin/sh\nphp -r 'echo \"<?php\";'\n",
            "bin/home"     -> "#!/home/php/bin/bash\n",
            "README"       -> "Usage:\n\n<?php\necho 1;\n",
            "LICENSE"      -> "text\n",
            "empty"        -> ""
          ) { root =>
              selected(root) shouldBe
                  List("bin/console", "bin/env", "bin/versions", "bom", "short", "tagged")
          }
      }

      "not look inside version control directories" in {
          inProject(
            ".git/objects/ab/cdef" -> Php,
            ".git/hooks/pre-push"  -> "#!/usr/bin/env php\n",
            ".svn/pristine"        -> Php,
            "lib/.hg/store"        -> Php,
            "lib/.hg/a.inc"        -> Php,
            ".github/script"       -> Php
          ) { root =>
              selected(root) shouldBe List(".github/script")
          }
      }

      "leave an unreadable file out without failing" in {
          inProject("script" -> Php, "a.inc" -> Php) { root =>
            val supported = Try {
                List("script", "a.inc").foreach(n =>
                    (root / n).setPermissions(
                      PosixFilePermissions.fromString("-w-------").asScala.toSet
                    )
                )
            }.isSuccess
            if !supported || (root / "script").isReadable then
              cancel("File permissions cannot make a file unreadable here")
            selected(root) shouldBe empty
          }
      }

      "drop an ignored file before looking at it" in {
          inProject("vendor/bin/tool" -> Php, "vendor/a.inc" -> Php, "app.inc" -> Php) { root =>
              selected(root, Config().withIgnoredFilesRegex("vendor.*")) shouldBe List("app.inc")
          }
      }

      "follow the same rules for a single-file input" in {
          inProject("run" -> Php, "lib.inc" -> Php, "c.inc" -> "int x;\n") { root =>
            selected(root / "run") shouldBe List("run")
            selected(root / "lib.inc") shouldBe List("lib.inc")
            selected(root / "c.inc") shouldBe empty
          }
      }
  }

  "the real parser" should {

      "build methods from every selected file and report nothing for a C include" in {
          inProject(
            "a.php"      -> "<?php\nfunction from_php() {}\n",
            "b.inc"      -> "<?php\nfunction from_inc() {}\n",
            "c.phtml"    -> "<?php\nfunction from_phtml() {}\n",
            "D.PHP"      -> "<?php\nfunction from_upper() {}\n",
            "e.module"   -> "<?php\nfunction from_module() {}\n",
            "bin/tool"   -> "#!/usr/bin/env php\n<?php\nfunction from_script() {}\n",
            "native.inc" -> "static int x = 1;\n"
          ) { root =>
            val config = Config(enableAstCache = false).withInputPath(root.pathAsString)
            val parser = PhpParser.getParser(config)
                .filter(_.parseFile((root / "a.php").pathAsString, None).isDefined)
                .getOrElse(cancel("No PHP runtime and php-parse available"))
            System.setProperty("chen.parse.report", "unused")
            ParseReporter.reset()
            val cpg = newEmptyCpg()
            try
              new AstCreationPass(config, cpg, parser)(using ValidationMode.Disabled)
                  .createAndApply()
              cpg.method.name("from_.*").name.l.sorted shouldBe List(
                "from_inc",
                "from_module",
                "from_php",
                "from_phtml",
                "from_script",
                "from_upper"
              )
              cpg.file.name.l.filter(_.endsWith("native.inc")) shouldBe empty
              ParseReporter.records shouldBe empty
            finally
              cpg.close()
              System.clearProperty("chen.parse.report")
              ParseReporter.reset()
          }
      }
  }
end PhpSourceSelectionTests
