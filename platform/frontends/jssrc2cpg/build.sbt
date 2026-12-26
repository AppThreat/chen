import scala.sys.process.stringToProcess
import scala.util.Try
import versionsort.VersionHelper
import com.typesafe.config.{Config, ConfigFactory}

name := "jssrc2cpg"

BareBuildSyntax.dependsOn(Projects.dataflowengineoss, Projects.x2cpg % "compile->compile;test->test")

libraryDependencies ++= Seq(
  "io.appthreat"        %% "cpg2"        % Versions.cpg,
  "com.lihaoyi"         %% "upickle"     % Versions.upickle,
  "com.typesafe"         % "config"      % Versions.typeSafeConfig,
  "com.michaelpollmeier" % "versionsort" % "1.0.17",
  "org.scalatest"       %% "scalatest"   % Versions.scalatest % Test
)

compile / javacOptions ++= Seq("-Xlint:all", "-Xlint:-cast", "-g")
Test / fork := false

enablePlugins(JavaAppPackaging, LauncherJarPlugin)

Universal / packageName       := name.value
Universal / topLevelDirectory := None
githubOwner                   := "appthreat"
githubRepository              := "chen"
credentials +=
    Credentials(
      "GitHub Package Registry",
      "maven.pkg.github.com",
      "appthreat",
      sys.env.getOrElse("GITHUB_TOKEN", "N/A")
    )

// the parse caches have JVM-wide switches that some suites turn off and on
Test / parallelExecution := false
