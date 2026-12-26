package io.appthreat.ruby2atom

import io.appthreat.ruby2atom.Frontend.*
import io.appthreat.x2cpg.astgen.AstGenConfig
import io.appthreat.x2cpg.passes.frontend.{
    TypeRecoveryParserConfig,
    XTypeRecovery,
    XTypeRecoveryConfig
}
import io.appthreat.x2cpg.typestub.TypeStubConfig
import io.appthreat.x2cpg.{X2CpgConfig, X2CpgMain}
import scopt.OParser

import java.nio.file.Paths

final case class Config(
  downloadDependencies: Boolean = false,
  useTypeStubs: Boolean = true,
  cacheDir: String = ""
) extends X2CpgConfig[Config]
    with TypeRecoveryParserConfig[Config]
    with TypeStubConfig[Config]
    with AstGenConfig[Config]:

  override val astGenProgramName: String        = "rbastgen"
  override val astGenConfigPrefix: String       = "ruby2atom"
  override val multiArchitectureBuilds: Boolean = true

  this.defaultIgnoredFilesRegex =
      List("spec", "tests?", "vendor").flatMap {
          directory =>
              List(
                s"(^|\\\\)$directory($$|\\\\)".r.unanchored,
                s"(^|/)$directory($$|/)".r.unanchored
              )
      }

  /** Directory for the rbastgen output cache; empty means `<input>/.chen`. */
  def withCacheDir(value: String): Config =
      copy(cacheDir = value).withInheritedFields(this)

  override def withTypeStubs(value: Boolean): Config =
      copy(useTypeStubs = value).withInheritedFields(this)
end Config

private object Frontend:

  implicit val defaultConfig: Config = Config()

  val cmdLineParser: OParser[Unit, Config] =
    val builder = OParser.builder[Config]
    import builder.*
    OParser.sequence(
      programName("ruby2atom"),
      opt[String]("cache-dir")
          .action((x, c) => c.withCacheDir(x))
          .text("Directory for the parse cache (default: <input>/.chen)."),
      TypeStubConfig.parserOptions
    )

object Main extends X2CpgMain(cmdLineParser, new Ruby2Atom()):

  def run(config: Config, rubySrc2Cpg: Ruby2Atom): Unit =
      rubySrc2Cpg.run(config)
