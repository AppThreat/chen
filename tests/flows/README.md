# Checks for lost data flows

A change to the data-flow engine or to a tagger can drop a true flow without failing any unit test. chen 4.0.22 did so. The two checks here run atom built on this chen, and compare what it reports with what it should. They are run by hand and are not part of CI. Run both before merging a change that is meant to remove flows, and before a release.

## Build atom on this chen

Publish chen under a version of its own, then build atom with it. `../atom` is a checkout of atom.

```bash
sbt 'set ThisBuild / version := "0.0.0-flows-SNAPSHOT"; publishLocal'
```

Set `chenVersion` in atom's `build.sbt` to `0.0.0-flows-SNAPSHOT` for the build, and do not commit that.

```bash
(cd ../atom && sbt stage)
```

The build is in `../atom/target/universal/stage`. The JavaScript cases need `astgen` of atom-parsetools on the `PATH`.

## Small programs

```bash
python3 tests/flows/check.py cases --atom ../atom/target/universal/stage
```

Each folder in `cases` holds a program and an `expected.txt`. A line `report app.js:5 -> app.js:7` names the start and the end of a flow that must be reported, `absent` one that must not be, and `gap` a true flow that is known to be missing. `language` is the language given to atom, and `options` holds more options for it. When a lost or a false flow is reported, add its program here together with the fix.

## Projects

```bash
python3 tests/flows/check.py compare --base <atom of the last release> --new ../atom/target/universal/stage
```

The base is the unpacked `atom.zip` of a release of atom. `projects.json` pins the projects, some of them as the compiled package on npm. Each is prepared once and kept in the folder given with `--cache`.

The projects are compared the way users scan them, with their packages installed and an SBOM. `npm` in `projects.json` names the folders whose packages are installed, and `sbom` is the type given to cdxgen. The packages are installed without their scripts, and no code of a project is run. This needs `npm`, and about 4 GB of disk space. The Java project has no SBOM, because cdxgen would run its Maven build.

The check fails when atom stops, when it reports nothing, or when a flow of the base is gone. A flow is not gone when a longer flow contains it, or when the same end is reported from another place on its path.

Look at the code of each lost flow. A true one is a bug in chen. A false one goes into `accepted-losses.txt` with the reason. After a release of atom, the entries for the earlier one can be removed.

`--only` limits either check to the names that match a pattern, such as `--only 'py-*'`.

A comparison on these projects shows what changed in them. It does not prove that nothing is lost elsewhere, so release notes should say what was compared.
