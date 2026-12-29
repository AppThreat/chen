package io.appthreat.dataflowengineoss.passes.reachingdef

import io.appthreat.dataflowengineoss.queryengine.ImplicitReceiver
import io.appthreat.x2cpg.passes.taggers.js.{JsModules, JsProject}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{Languages, Operators}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.annotation.tailrec
import scala.collection.mutable

/** The variables that hold what a file imports from a package (JavaScript and Python), read once
  * per graph, and the calls on them that leave them as they were.
  *
  * A module that the language ships, such as `path` in `path.resolve(name)`, is not changed by a
  * call on it, unless it is one of those that keep what they are handed. Any other package can keep
  * what it is given (`queue.push(x)` and later `queue.pop()`), so a call on it changes it when the
  * file takes something back from the package elsewhere, see `storingReceivers`.
  *
  * The built-in types of Python are read along with them: `str` in `str.strip(name)` is a variable
  * of the module that nothing can be stored in, see `builtinTypes`.
  */
private object PackageImports:

  /** Node ids only: a value that held nodes would keep its weak key, the graph, alive.
    *
    * @param packages
    *   variables holding what a package gives or a built-in type, the copies in closures included
    * @param stores
    *   the receivers of the calls that change such a variable, see `storingReceivers`
    */
  private case class Packages(packages: Set[Long], stores: Set[Long])

  private val byGraph = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Packages]()
  )

  /** Whether `identifier` is the package a call is made on and the call leaves it as it was. */
  def isUnchangedByCall(identifier: Identifier): Boolean =
      identifier.argumentIndex == 0 && {
          val found =
              byGraph.computeIfAbsent(identifier.graph, graph => read(Cpg(using graph)))
          identifier.refsTo.exists(variable => found.packages.contains(variable.id())) &&
          !found.stores.contains(identifier.id())
      }

  private def read(cpg: Cpg): Packages =
    val isJs = ImplicitReceiver.isJs(cpg.graph)
    if !isJs && !cpg.metaData.language.headOption.contains(Languages.PYTHONSRC) then
      return Packages(Set.empty, Set.empty)

    // a closure reads a variable of the method around it through a local of its own
    val locals = cpg.local.l
    val copies = locals.filter(_.closureBindingId.isDefined).groupBy(_.closureBindingId)
    val outerOf: Map[Long, Declaration] = (locals ++ cpg.parameter.l).flatMap { variable =>
        Iterator(variable: Declaration).closureBinding
            .flatMap(binding => copies.getOrElse(binding.closureBindingId, Nil))
            .map(_.id() -> variable)
    }.toMap
    def rootOf(variable: Declaration): Long =
        outerOf.get(variable.id()).map(rootOf).getOrElse(variable.id())

    val (unchanging, keeping, standard) = packageVariables(cpg, isJs)
    val keepingRoots                    = keeping.map(rootOf)
    val builtins = if isJs then Set.empty[Long] else builtinTypes(cpg, locals, rootOf)
    val roots    = unchanging.map(rootOf) ++ keepingRoots ++ builtins
    val packages = locals.filter(local => roots.contains(rootOf(local)))
    Packages(
      packages.map(_.id()).toSet,
      storingReceivers(
        packages.filter(l => keepingRoots.contains(rootOf(l))),
        rootOf,
        standard.map(rootOf),
        cpg.method.isExternal(false).name.toSet
      )
    )
  end read

  /** The variables that hold a built-in type of Python, such as `str` and `bytes`. The front end
    * assigns the type to the name at the top of each module that uses it. A name that the module
    * assigns anything else to is left out.
    */
  private def builtinTypes(
    cpg: Cpg,
    locals: List[Local],
    rootOf: Declaration => Long
  ): Set[Long] =
    def isBuiltin(value: Expression): Boolean =
        value match
          case ref: TypeRef => ref.code.startsWith("__builtins__.")
          case _            => false
    val named = cpg.typeRef.filter(isBuiltin).inCall.nameExact(Operators.assignment)
        .flatMap(_.argumentOption(1)).collectAll[Identifier].refsTo.map(rootOf).toSet
    val assignedElse = locals.filter(local => named.contains(rootOf(local))).filter(
      _.referencingIdentifiers.exists(id =>
          id.argumentIndex == 1 && id.inCall.exists(call =>
              call.name.startsWith(Operators.assignment) &&
                  !call.argumentOption(2).exists(isBuiltin)
          )
      )
    )
    named -- assignedElse.map(rootOf)
  end builtinTypes

  /** One call on a package or on something read off it.
    *
    * @param direct
    *   the package itself is the receiver, so that the call can be found to change it
    */
  private case class PackageCall(call: Call, receiver: Long, direct: Boolean)

  /** The receivers of the calls that change a package which can keep what it is given. Two forms of
    * a call on it count, each where the file takes something back from the package elsewhere.
    *
    * A call written as a statement: its result is thrown away, so it is made for what it does. Any
    * result that is read, any member that is read, the package handed on as a value, a callback
    * handed to it and a `then` on what it returns take something back.
    *
    * A call whose result is read, such as `ok = store.set(k, v)`, can as well be a helper that
    * keeps nothing (`_.trim(x)`, `express.static(dir)`). It counts only where it is handed a value
    * and the later call reads like a retrieval: it asks for the same key (`get(k)`), or it has a
    * name that reads and is handed nothing but functions (`pop()`, `each(f)`, `on('data', f)`).
    * Handing the package on counts as well.
    */
  private def storingReceivers(
    packages: List[Local],
    rootOf: Declaration => Long,
    standardLibrary: Set[Long],
    functions: Set[String]
  ): Set[Long] =
    /* The outermost of the member reads that start at `node`: `a.b[c]` for `a`. */
    @tailrec def readOff(node: Expression): Expression =
        node.astParent match
          case access: Call if MemberReads.contains(access.name) && node.argumentIndex == 1 =>
              readOff(access)
          case _ => node

    def takes(call: Call): Boolean =
        isUsed(call) || handed(call).exists(isFunction(_, functions)) || hasThen(call)

    packages.flatMap(local => local.referencingIdentifiers.l.map(rootOf(local) -> _))
        .groupMap(_._1)(_._2).toList.flatMap { (root, identifiers) =>
          val calls = mutable.ListBuffer.empty[PackageCall]
          // reads of the package or of a member, and the places that hand it on
          val members  = mutable.ListBuffer.empty[Long]
          val handedOn = mutable.ListBuffer.empty[Long]
          identifiers.foreach { identifier =>
            val value = readOff(identifier)
            value.astParent match
              case call: Call
                  if !call.name.startsWith("<operator>") &&
                      (value.argumentIndex == 0 || call.receiver.contains(value)) =>
                  val direct = value == identifier && identifier.argumentIndex == 0
                  calls += PackageCall(call, identifier.id(), direct)
              // the target of an assignment is written
              case a: Call
                  if a.name.startsWith("<operator>.assignment") &&
                      value.argumentIndex == 1 =>
              case _ =>
                  if value == identifier then handedOn += identifier.id()
                  else members += identifier.id()
          }
          calls.filter(_.direct).filter { write =>
            val others = calls.filter(_.call != write.call)
            if isDiscarded(write.call) then
              members.nonEmpty || handedOn.nonEmpty || others.exists(c => takes(c.call))
            else
              !standardLibrary.contains(root) && passesValue(write.call, functions) &&
              (handedOn.nonEmpty || others.exists(c =>
                  readsBack(c.call, write.call, functions)
              ))
          }.map(_.receiver)
        }.toSet
  end storingReceivers

  /** Whether the argument is a function. `functions` are the names of the project's own. */
  private def isFunction(argument: Expression, functions: Set[String]): Boolean =
      argument match
        case _: MethodRef   => true
        case id: Identifier => functions.contains(id.name)
        case _              => false

  private def handed(call: Call): List[Expression] =
      call.argument.l.filter(a => a.argumentIndex > 0 || a.argumentName.isDefined)

  /** Whether the call is handed something that can carry an input. */
  def passesValue(call: Call, functions: Set[String]): Boolean =
      handed(call).exists(a => !a.isInstanceOf[Literal] && !isFunction(a, functions))

  /** Whether `read` asks for what `write` was handed, see `storingReceivers`. */
  def readsBack(read: Call, write: Call, functions: Set[String]): Boolean =
    val arguments = handed(read)
    val sameKey = handed(write).sizeIs >= 2 &&
        arguments.headOption.exists(key => handed(write).head.code == key.code) &&
        arguments.drop(1).forall(a => a.isInstanceOf[Literal] || isFunction(a, functions))
    val retrieval = Retrieval.matches(read.name) &&
        (arguments.isEmpty || arguments.exists(isFunction(_, functions)) &&
            arguments.forall(a => a.isInstanceOf[Literal] || isFunction(a, functions)))
    sameKey || retrieval

  /** The names under which a call gives back what was kept. */
  private val Retrieval =
      ("(get|pop|shift|take|read|load|fetch|peek|next|each|forEach|on|once|process|consume|" +
          "subscribe|receive|poll|dequeue|values|entries|keys|all|list|find|drain)" +
          "([A-Z_0-9].*)?").r

  /** Whether the value of `call` is received by a `then`, which is lowered to `(_tmp_0 =
    * call).then(f)`.
    */
  private def hasThen(call: Call): Boolean =
      call.astParent match
        case assignment: Call if assignment.name == Operators.assignment =>
            assignment.argument.code.headOption.exists(_.startsWith("_tmp_")) &&
            (assignment.astParent match
              case access: Call => access.code.endsWith(".then")
              case _            => false
            )
        case _ => false

  private val MemberReads = Set(
    Operators.fieldAccess,
    Operators.indexAccess,
    Operators.indirectFieldAccess,
    Operators.indirectIndexAccess
  )

  /** Operators that are thrown away with their operand when their own value is. */
  private val PassOn = Set(
    "<operator>.await",
    "<operator>.void",
    Operators.logicalAnd,
    Operators.logicalOr,
    Operators.conditional
  )

  /** Whether nothing reads the value of `node`: it is written as a statement, possibly behind
    * `await`, `void`, a condition or the continuations of a promise.
    */
  def isDiscarded(node: AstNode): Boolean =
      node.astParent match
        case _: Block            => true
        case _: ControlStructure => node.order > 1
        // the body of `x => store.put(x)`, which is mostly run for its effect
        case r: Return                          => !r.code.startsWith("return")
        case c: Call if PassOn.contains(c.name) => isDiscarded(c)
        // `a.put(x).then(f)` lowers to `(_tmp_0 = a.put(x)).then(f)`
        case c: Call
            if c.name == Operators.assignment && c.argument.code.head.startsWith("_tmp_") =>
            c.astParent match
              case access: Call if access.name == Operators.fieldAccess =>
                  Set("then", "catch", "finally").exists(n => access.code.endsWith(s".$n")) &&
                  isDiscarded(access.astParent)
              case _ => false
        case _ => false

  /** Whether the value of `call` is read. The value of an arrow function's body can be both. */
  private def isUsed(call: Call): Boolean =
      !isDiscarded(call) || call.astParent.isInstanceOf[Return]

  /** The locals of each file that an import from a package is bound to: those no call changes,
    * those of packages that can keep what they are given, and among those the ones that come from
    * the standard library of Python.
    */
  private def packageVariables(
    cpg: Cpg,
    isJs: Boolean
  ): (Set[Declaration], Set[Declaration], Set[Declaration]) =
    val ownPackages = cpg.configFile.name(".*package[.]json").content.l.flatMap(
      io.circe.parser.parse(_).toOption.flatMap(_.hcursor.get[String]("name").toOption)
    )
    val listed = JsProject(cpg).dependencies.filterNot((_, version) =>
        Seq("file:", "link:", "portal:", "workspace:", "./", "../").exists(version.startsWith)
    ).keySet -- ownPackages
    val root      = cpg.metaData.root.headOption.getOrElse("")
    val fileNames = cpg.file.name.l.map(_.stripPrefix(root).replace('\\', '/').stripPrefix("/"))
    // the scanned directory can be the package itself
    val ownNames = fileNames.flatMap(_.split("/").map(_.takeWhile(_ != '.'))).toSet +
        java.io.File(root).getName

    // With a `baseUrl`, a bare specifier can name a file or directory under it, whatever Node
    // ships under that name. The directories that hold a tsconfig or jsconfig with one.
    val baseUrls = cpg.configFile.name(".*[tj]sconfig[^/\\\\]*[.]json").l.flatMap { config =>
      val name      = config.name.stripPrefix(root).replace('\\', '/').stripPrefix("/")
      val directory = name.take(name.lastIndexOf('/') + 1)
      "\"baseUrl\"\\s*:\\s*\"([^\"]*)\"".r.findAllMatchIn(config.content).map { found =>
        val base = found.group(1).split('/').filterNot(s => s.isEmpty || s == ".")
        directory + base.map(_ + "/").mkString
      }
    }
    def isUnderBaseUrl(module: String): Boolean =
        baseUrls.exists { base =>
          val path = base + module
          fileNames.exists(f => f.startsWith(path + ".") || f.startsWith(path + "/"))
        }

    /** `fs` and `fs/promises`. With a `baseUrl`, `domain/store` can be a file of the project. */
    def isShippedWithNode(module: String): Boolean =
        JsModules.isNodeBuiltin(module) &&
            (module.startsWith("node:") ||
                (!module.contains('/') || module.endsWith("/promises")) && !isUnderBaseUrl(module))

    /* What a call on the import can do to it: nothing for a module the language ships, and for
     * anything else what `storingReceivers` finds. None for what can be the project's own. In
     * JavaScript a package is what Node ships or a package.json of the project lists. In Python it
     * is what no file or directory of the project has the name of.
     */
    def keeps(i: Import): Option[Boolean] =
        i.importedEntity.flatMap { entity =>
            if isJs then
              val module = JsModules.splitEntity(entity)._1
              if isShippedWithNode(module) then
                val name = module.stripPrefix("node:").takeWhile(_ != '/')
                // the modules that keep what they are handed are left as any other object
                Option.when(!NodeModulesThatKeep.contains(name))(false)
              else
                Option.when(JsModules.packageOf(module).exists(listed.contains))(true)
            else
              val top = entity.takeWhile(c => c == '_' || c.isLetterOrDigit)
              Option.when(!entity.startsWith(".") && !ownNames.contains(top)) {
                  // `from a import b` can give an object that keeps state
                  val asModule     = i.call.exists(_.argumentOption(1).exists(_.code.isEmpty))
                  val keepsNothing = !PythonModulesThatKeep.contains(top) || entity == "os.path"
                  !(asModule && PythonStandardLibrary.contains(top) && keepsNothing)
              }
        }

    /** `const store = require('memory-store')()` holds what the package made and not the package.
      */
    def holdsPackage(i: Import): Boolean =
        i.call.inAst.collectAll[Call].takeWhile(_.name != Operators.assignment).forall(c =>
            c.name == "require" || c.name == "import" || c.name.startsWith("<operator>")
        )

    val bound = cpg.imports.l.filter(holdsPackage).flatMap { i =>
        keeps(i).toList.flatMap { canKeep =>
          val standard = !isJs && i.importedEntity.exists(entity =>
              PythonStandardLibrary.contains(entity.takeWhile(c => c == '_' || c.isLetterOrDigit))
          )
          i.call.method.flatMap(_.local).filter(local =>
              local.closureBindingId.isEmpty &&
                  i.importedAs.map(JsModules.boundName).contains(local.name)
          ).map(local => (canKeep, standard, local: Declaration))
        }
    }
    val (keeping, unchanging) = bound.partition(_._1)
    (
      unchanging.map(_._3).toSet,
      keeping.map(_._3).toSet,
      keeping.filter(_._2).map(_._3).toSet
    )
  end packageVariables

  /** `fs` keeps what is written to a file, `process` the working directory and the listeners. */
  private val NodeModulesThatKeep: Set[String] = Set(
    "async_hooks",
    "cluster",
    "diagnostics_channel",
    "dns",
    "events",
    "fs",
    "inspector",
    "module",
    "perf_hooks",
    "process",
    "sqlite",
    "tls",
    "trace_events",
    "vm",
    "worker_threads"
  )

  /** Modules of the standard library with settings, registries or storage that are read back. */
  private val PythonModulesThatKeep: Set[String] = Set(
    "atexit",
    "builtins",
    "codecs",
    "contextvars",
    "copyreg",
    "csv",
    "gc",
    "gettext",
    "linecache",
    "locale",
    "logging",
    "mimetypes",
    "os",
    "random",
    "readline",
    "shelve",
    "shutil",
    "signal",
    "site",
    "socket",
    "sqlite3",
    "ssl",
    "sys",
    "tempfile",
    "warnings",
    "webbrowser"
  )

  /** `sys.stdlib_module_names` of CPython 3.15, without the private modules. */
  private val PythonStandardLibrary: Set[String] =
      """
          abc annotationlib antigravity argparse array ast asyncio atexit base64 bdb binascii bisect
          builtins bz2 cProfile calendar cmath cmd code codecs codeop collections colorsys
          compileall compression concurrent configparser contextlib contextvars copy copyreg csv
          ctypes curses dataclasses datetime dbm decimal difflib dis doctest email encodings
          ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib
          functools gc genericpath getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac
          html http idlelib imaplib importlib inspect io ipaddress itertools json keyword linecache
          locale logging lzma mailbox marshal math mimetypes mmap modulefinder msvcrt
          multiprocessing netrc nt ntpath nturl2path numbers opcode operator optparse os pathlib pdb
          pickle pickletools pkgutil platform plistlib poplib posix posixpath pprint profile
          profiling pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random re
          readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex
          shutil signal site smtplib socket socketserver sqlite3 ssl stat statistics string
          stringprep struct subprocess symtable sys sysconfig syslog tabnanny tarfile tempfile
          termios textwrap this threading time timeit tkinter token tokenize tomllib trace traceback
          tracemalloc tty turtle turtledemo types typing unicodedata unittest urllib uuid venv
          warnings wave weakref webbrowser winreg winsound wsgiref xml xmlrpc zipapp zipfile
          zipimport zlib zoneinfo""".split("\\s+").toSet
end PackageImports
