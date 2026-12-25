name                     := "chen"
ThisBuild / organization := "io.appthreat"
ThisBuild / version      := "4.0.18"
ThisBuild / scalaVersion := "3.10.1"

val cpgVersion = "3.1.3"

// NB: named `platformProject`, not `platform`, to avoid ambiguity with sbt's
// own Keys.platform; the project id itself stays "platform" (see Projects.scala)
lazy val platformProject = Projects.platform
lazy val dataflowengineoss = Projects.dataflowengineoss
lazy val semanticcpg       = Projects.semanticcpg
lazy val c2cpg             = Projects.c2cpg
lazy val x2cpg             = Projects.x2cpg
lazy val pysrc2cpg         = Projects.pysrc2cpg
lazy val jssrc2cpg         = Projects.jssrc2cpg
lazy val javasrc2cpg       = Projects.javasrc2cpg
lazy val jimple2cpg        = Projects.jimple2cpg
lazy val php2atom          = Projects.php2atom
lazy val ruby2atom         = Projects.ruby2atom
lazy val edg2atom          = Projects.edg2atom

lazy val aggregatedProjects: Seq[ProjectReference] = Seq(
  Projects.platform,
  dataflowengineoss,
  semanticcpg,
  c2cpg,
  x2cpg,
  pysrc2cpg,
  jssrc2cpg,
  javasrc2cpg,
  jimple2cpg,
  php2atom,
  ruby2atom,
  edg2atom
)

ThisBuild / libraryDependencies ++= Seq(
  "org.slf4j" % "slf4j-api" % "2.0.20",
  "org.slf4j" % "slf4j-nop" % "2.0.20" % Optional
)

ThisBuild / excludeDependencies ++= Seq(
  ExclusionRule("com.google.protobuf", "protobuf-java-util"),
  ExclusionRule("com.github.tototoshi", "scala-csv_3"),
  ExclusionRule("au.com.bytecode", "opencsv")
)

ThisBuild / compile / javacOptions ++= Seq(
  "-Xlint",
  "--release=23"
) ++ {
    // fail early if users with JDK8 try to run this
    val javaVersion = sys.props("java.specification.version").toFloat
    assert(javaVersion.toInt >= 23, s"this build requires JDK23+ - you're using $javaVersion")
    Nil
}

ThisBuild / scalacOptions ++= Seq(
  "-deprecation",
  "--release",
  "23",
  // Scala 3.10.1 reports E235 on every `case e: Throwable`, although the check belongs to
  // -Wunreasonable-catch, which is off (a precedence slip in TryCatchPatterns). The catches here
  // are deliberate: a file that overflows the stack is reported and left out, not fatal
  "-Wconf:id=E235:s"
)

lazy val createDistribution = taskKey[File]("Create a complete chen distribution")

ThisBuild / resolvers ++= Seq(
  Resolver.mavenLocal,
  "Sonatype OSS".at("https://oss.sonatype.org/content/repositories/public"),
  "Atlassian".at("https://packages.atlassian.com/mvn/maven-atlassian-external"),
  "Gradle Releases".at("https://repo.gradle.org/gradle/libs-releases/")
)

ThisBuild / assemblyMergeStrategy := {
    case PathList("javax", "servlet", xs*)          => MergeStrategy.first
    case PathList(ps*) if ps.last.endsWith(".html") => MergeStrategy.first
    case "application.conf"                         => MergeStrategy.concat
    case "unwanted.txt"                             => MergeStrategy.discard
    case x                                          => MergeStrategy.preferProject
}

ThisBuild / versionScheme := Some("early-semver")

ThisBuild / Test / fork       := true
// sbt 2 runs the suites of a forked test JVM in parallel by default; several
// frontends keep JVM-global state (soot's Scene, javaparser internals, shared
// AST caches) that concurrent suites corrupt
ThisBuild / Test / testForkedParallel := false
// executeTests reads it through a dynamic task, which lintUnused cannot see
Global / excludeLintKeys += testForkedParallel
// sbt 2 packs test classes+resources into jars (exportJars := true), which
// turns getResource URLs into jar: URLs; keep exploded dirs so tests can read
// resources as plain files
ThisBuild / Test / exportJars := false
Global / onChangedBuildSource := ReloadOnSourceChanges

githubOwner      := "appthreat"
githubRepository := "chen"

// Avoids running root tasks on the benchmarks project
lazy val root = project
    .in(file("."))
    .aggregate(aggregatedProjects*)
    .enablePlugins(JavaAppPackaging, ClasspathJarPlugin)
    .settings(
      // sbt 2 applies bare settings to every subproject, so root-only settings
      // must live on the root project explicitly
      publish / skip := true, // don't publish the root project
      createDistribution := Def.uncached {
          val distributionFile = file("target/chen.zip")
          val zip              = (Projects.platform / (Universal / packageBin)).value
          // sbt 2 packages to virtual-file refs; materialize via the file converter
          IO.copyFile(fileConverter.value.toPath(zip).toFile, distributionFile)
          println(s"created distribution - resulting files: $distributionFile")
          distributionFile
      }
    )

ThisBuild / Test / packageBin / publishArtifact := true
