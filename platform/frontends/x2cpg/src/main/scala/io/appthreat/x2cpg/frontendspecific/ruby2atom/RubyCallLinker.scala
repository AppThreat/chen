package io.appthreat.x2cpg.frontendspecific.ruby2atom

import io.appthreat.x2cpg.Defines as XDefines
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{
    DispatchTypes,
    EdgeTypes,
    ModifierTypes,
    Operators,
    PropertyNames
}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.passes.CpgPass
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{Limits, RubyApplications}

import scala.collection.mutable
import scala.util.matching.Regex

/** Names the callee of a Ruby call to a method of the project, which ruby2atom leaves
  * `<unknownFullName>`: without it no call reaches a body, and data flow stops at every call
  * between a controller and its models. A call is named when exactly one method of the project
  * fits:
  *   - the method the frontend found in scope (`POSSIBLE_TYPES`);
  *   - for a constant receiver (`Benefits.save(file)`, `Admin::User.find_by_token(t)`), the method
  *     of that name declared by the class or module of that name;
  *   - for a receiver made by `new` (`Report.new(x).run(y)`, or a variable that only holds such an
  *     object), the method of that name of the class or of what it inherits from and includes;
  *   - for an implicit or explicit `self` (`helper(x)`), the method of that name declared by the
  *     class, module or file the call is in, innermost first, each with what it inherits from and
  *     includes;
  *   - for `super`, the method of the same name further up;
  *   - otherwise the only method of the project with that name, when Ruby's own classes have none
  *     of it and the number of arguments fits.
  *
  * A method made by `define_method(:name) { ... }` counts as one declared by the class.
  *
  * The frontend cannot tell a call without arguments and parentheses (`load_report`,
  * `user.command`) from the read of an attribute, and writes both as a field access. Where a method
  * is found for it, it becomes the call it is. `method(:name)` becomes a reference to the method.
  *
  * The call keeps its dynamic dispatch: the call graph links it, and its overrides, by this name.
  */
class RubyCallLinker(cpg: Cpg) extends CpgPass(cpg):

  import RubyCallLinker.*

  override def run(builder: DiffGraphBuilder): Unit =
    val namesHeld = new RubyNamesHeld(cpg)
    val index     = new MethodIndex(cpg, namesHeld)

    def addOverrides(call: Call, name: String, method: String): Unit =
        index.overridesOf(call, name).filter(_.fullName != method)
            .foreach(builder.addEdge(call, _, EdgeTypes.CALL))

    // `Resque.enqueue` is named after the constant it is called on
    val unresolved = cpg.call.methodFullNameExact(XDefines.DynamicCallUnknownFullName) ++
        cpg.call.nameExact(QueueCalls.toSeq*).methodFullNameNot(
          XDefines.DynamicCallUnknownFullName
        ) ++ callsNamedLikeKernel(index)
    val leftToIncluders = mutable.ArrayBuffer.empty[(Call, Method)]
    unresolved.foreach { call =>
      val hinted = call.possibleTypes.filter(index.isMethod).distinct.toList
      def found  = index.calleesOf(Called(call, call.name, call.argument.l))
      (if hinted.nonEmpty then hinted else found) match
        case single :: Nil =>
            builder.setNodeProperty(call, PropertyNames.METHOD_FULL_NAME, single)
            if isOfKernel(call) then
              builder.setNodeProperty(
                call,
                PropertyNames.DISPATCH_TYPE,
                DispatchTypes.DYNAMIC_DISPATCH
              )
            index.calledThrough(call, single).foreach(builder.addEdge(call, _, EdgeTypes.CALL))
            if index.isOnSelf(call) then addOverrides(call, call.name, single)
        // `step(x)` in a module that leaves `step` to the classes that include it
        case Nil if index.isOnSelf(call) =>
            leftToIncluders ++= index.overridesOf(call, call.name).map(call -> _)
        case _ =>
    }

    // `send(STEPS[key], x)`, where the program writes down the names that it can call
    cpg.call.nameExact(SendCalls.toSeq*).foreach { call =>
        call.argumentOption(1).filterNot(_.isInstanceOf[Literal]).foreach { name =>
          val passed = call.argument.filterNot(_ == name).l
          val names  = namesHeld.in(name).toList.sorted
          def becomes(calledName: String, fullName: String): Unit =
            builder.setNodeProperty(call, PropertyNames.NAME, calledName)
            builder.setNodeProperty(call, PropertyNames.METHOD_FULL_NAME, fullName)
            builder.setNodeProperty(name, PropertyNames.ARGUMENT_INDEX, -1: Integer)
            passed.filter(_.argumentIndex > 1).foreach(a =>
                builder.setNodeProperty(
                  a,
                  PropertyNames.ARGUMENT_INDEX,
                  (a.argumentIndex - 1): Integer
                )
            )
          val callees = names.flatMap(n =>
              index.calleesOf(Called(call, n, passed)) match
                case single :: Nil => index.method(single)
                case _             => None
          ).distinct
          callees match
            case first :: others =>
                becomes(first.name, first.fullName)
                others.foreach(builder.addEdge(call, _, EdgeTypes.CALL))
            case Nil =>
                // `name = :system; send(name, x)`. Of several methods the call is named after the
                // one that runs what it is given.
                val onKernel = index.isOnSelf(call) || call.code.contains("Kernel")
                names.find(n => onKernel && RunsText.contains(n)) match
                  case Some(n) => becomes(n, s"$KernelPrefix$n")
                  case _ if names.sizeIs == 1 =>
                      becomes(names.head, XDefines.DynamicCallUnknownFullName)
                  case _ =>
        }
    }

    // `user.attributes = values` is `user.assign_attributes(values)`, unless the program has a
    // writer of that name
    if !index.declares("attributes=") then
      cpg.call.nameExact(Operators.assignment).foreach { call =>
          for
            case target: Call <- call.argumentOption(1)
            if target.name == Operators.fieldAccess && target.code.endsWith(".attributes")
            receiver <- target.argumentOption(1)
            value    <- call.argumentOption(2)
          do
            builder.setNodeProperty(call, PropertyNames.NAME, "assign_attributes")
            builder.setNodeProperty(
              call,
              PropertyNames.METHOD_FULL_NAME,
              XDefines.DynamicCallUnknownFullName
            )
            builder.setNodeProperty(
              call,
              PropertyNames.DISPATCH_TYPE,
              DispatchTypes.DYNAMIC_DISPATCH
            )
            builder.addEdge(call, receiver, EdgeTypes.AST)
            builder.addEdge(call, receiver, EdgeTypes.ARGUMENT)
            builder.setNodeProperty(receiver, PropertyNames.ARGUMENT_INDEX, 0: Integer)
            builder.setNodeProperty(value, PropertyNames.ARGUMENT_INDEX, 1: Integer)
            target.argumentOption(2).foreach(builder.removeNode)
            builder.removeNode(target)
      }
    end if

    // `super` in a method `system` that no class above has is the method of Kernel
    cpg.call.nameExact("super").filter(c => RunsText.contains(c.method.name)).foreach { call =>
        if index.calleesOf(Called(call, call.name, call.argument.l)).isEmpty then
          builder.setNodeProperty(call, PropertyNames.NAME, call.method.name)
          builder.setNodeProperty(
            call,
            PropertyNames.METHOD_FULL_NAME,
            s"$KernelPrefix${call.method.name}"
          )
    }

    // `User.new(attributes)` of a class that leaves its constructor to `ActiveRecord::Base`
    cpg.call.nameExact("initialize").foreach { call =>
        index.libraryConstructorOf(call).foreach(
          builder.setNodeProperty(call, PropertyNames.METHOD_FULL_NAME, _)
        )
    }

    // `User[id]` looks a record up, whereas `Set[id]` and `Point[x, y]` hold what they are given
    cpg.call.nameExact("[]").methodFullNameExact(XDefines.DynamicCallUnknownFullName)
        .filter(index.isOnModel).foreach(
          builder.setNodeProperty(_, PropertyNames.METHOD_FULL_NAME, RecordLookup)
        )

    // `total + price` and `settings[key] = value` of a class that has such a method. The value is
    // the second argument of the assignment and the second parameter of `[]=`.
    def becomesCallOf(call: Call, method: String): Unit =
      builder.setNodeProperty(call, PropertyNames.METHOD_FULL_NAME, method)
      builder.setNodeProperty(call, PropertyNames.DISPATCH_TYPE, DispatchTypes.DYNAMIC_DISPATCH)
    OperatorMethods.filter((_, name) => index.declares(name)).foreach { (operator, name) =>
        cpg.call.nameExact(operator).filter(c =>
            c.argument.size == 2 && (operator != Operators.equals || name == equalityOf(c))
        ).foreach { call =>
            index.calleesOf(Called(call, name, call.argument(1) :: Nil)) match
              case single :: Nil =>
                  builder.setNodeProperty(call, PropertyNames.NAME, name)
                  builder.setNodeProperty(
                    call.argument(1),
                    PropertyNames.ARGUMENT_INDEX,
                    0: Integer
                  )
                  builder.setNodeProperty(
                    call.argument(2),
                    PropertyNames.ARGUMENT_INDEX,
                    1: Integer
                  )
                  becomesCallOf(call, single)
              case _ =>
        }
    }
    if index.declares("[]=") then
      for
        call    <- cpg.call.nameExact(Operators.assignment).filter(_.argument.size == 2)
        element <- call.argumentOption(1).collect { case c: Call => c }
        if element.name == Operators.indexAccess
        receiver <- element.argumentOption(1)
      do
        index.calleesOf(Called(call, "[]=", receiver :: Nil)) match
          case single :: Nil =>
              builder.setNodeProperty(call, PropertyNames.NAME, "[]=")
              becomesCallOf(call, single)
          case _ =>

    // `self[key]` and `settings[key]` of a class with a method `[]` of its own
    if index.declares("[]") then
      cpg.call.nameExact(Operators.indexAccess).filter(a => a.argument.size == 2 && !isAssigned(a))
          .foreach { access =>
            val receiver = access.argument(1)
            index.calleesOf(Called(access, "[]", receiver :: Nil)) match
              case single :: Nil =>
                  builder.setNodeProperty(access, PropertyNames.NAME, "[]")
                  becomesCallOf(access, single)
                  builder.setNodeProperty(
                    access.argument(2),
                    PropertyNames.ARGUMENT_INDEX,
                    1: Integer
                  )
                  builder.setNodeProperty(receiver, PropertyNames.ARGUMENT_INDEX, 0: Integer)
              case _ =>
          }

    val accesses =
        for
          access   <- cpg.call.nameExact(Operators.fieldAccess).filter(isCallWithoutArguments).l
          field    <- access.argumentOption(2).collect { case f: FieldIdentifier => f }
          receiver <- access.argumentOption(1)
        yield
          val callees = index.calleesOf(Called(access, field.code, receiver :: Nil))
          val overrides =
              if callees.isEmpty && isSelf(receiver) then index.overridesOf(access, field.code)
              else Nil
          (access, field, receiver, callees, overrides)

    // An attribute that modules read all over a library, as `klass` in ActiveRecord, leads from
    // each of these places to all that make such an object, and says little about any of them.
    val readOften: Set[Long] =
        (leftToIncluders.map(_._2) ++ accesses.flatMap(_._5)).groupBy(_.id()).valuesIterator
            .filter(reads => reads.sizeIs > Limits.RubyAttributeReads && isReader(reads.head)).map(
              _.head.id()
            ).toSet
    leftToIncluders.filterNot((_, method) => readOften(method.id()))
        .foreach(builder.addEdge(_, _, EdgeTypes.CALL))

    accesses.foreach { (access, field, receiver, known, overrides) =>
      val name    = field.code
      val callees = known ++ overrides.filterNot(m => readOften(m.id())).map(_.fullName)
      if callees.sizeIs == 1 || name == ProcCall then
        builder.setNodeProperty(access, PropertyNames.NAME, name)
        builder.setNodeProperty(
          access,
          PropertyNames.METHOD_FULL_NAME,
          callees.headOption.getOrElse(XDefines.DynamicCallUnknownFullName)
        )
        builder.setNodeProperty(
          access,
          PropertyNames.DISPATCH_TYPE,
          DispatchTypes.DYNAMIC_DISPATCH
        )
        builder.setNodeProperty(receiver, PropertyNames.ARGUMENT_INDEX, 0: Integer)
        builder.removeNode(field)
        if isSelf(receiver) then callees.headOption.foreach(addOverrides(access, name, _))
    }

    cpg.call.nameExact("method", "instance_method").foreach { call =>
      val name = call.argumentOption(1).flatMap {
          case l: Literal => Some(l.code.stripPrefix(":").replaceAll("[\"']", ""))
          // `name = :start; method(name)`, where it can be one method only
          case held => Some(namesHeld.in(held)).filter(_.sizeIs == 1).map(_.head)
      }
      name.map(n =>
          index.calleesOf(Called(call, n, call.argumentOption(0).toList, anyArguments = true))
      ) match
        case Some(single :: Nil) =>
            val ref = NewMethodRef().code(call.code).methodFullName(single).typeFullName(single)
                .lineNumber(call.lineNumber).columnNumber(call.columnNumber)
                .order(call.order).argumentIndex(call.argumentIndex)
                .argumentName(call.argumentName)
            builder.addNode(ref)
            call.inE(EdgeTypes.AST, EdgeTypes.ARGUMENT, EdgeTypes.RECEIVER).forEachRemaining(e =>
                builder.addEdge(e.outNode().asInstanceOf[StoredNode], ref, e.label())
            )
            call.ast.foreach(builder.removeNode)
        case _ =>
    }
  end run

  /** `print(text)` in a class that has a method `print`. Ruby finds it before that of Kernel, which
    * the frontend names the call after.
    */
  private def callsNamedLikeKernel(index: MethodIndex): Iterator[Call] =
      cpg.call.filter(call =>
          isOfKernel(call) && index.declares(call.name) && index.isOnSelf(call) &&
              index.isMethodAround(call) && !isAliasBefore(call)
      )

  /** `alias run_program system` in front of `def system(x)` is still the method of Kernel. */
  private def isAliasBefore(call: Call): Boolean =
    val method = call.method
    method.name != call.name && method.code.endsWith("(*args, &block)") &&
    method.code.startsWith("def ") && call.code.startsWith(s"${call.name}(") &&
    cpg.method.nameExact(call.name).filter(m =>
        m.astParentFullName == method.astParentFullName && m.filename == method.filename
    ).forall(_.lineNumber.exists(line => method.lineNumber.exists(line.intValue >= _.intValue)))
end RubyCallLinker

object RubyCallLinker:

  private val KernelPrefix = "__core.Kernel."

  private def isOfKernel(call: Call): Boolean = call.methodFullName.startsWith(KernelPrefix)

  /** The methods of Kernel that run what they are given as a program or as code. */
  private val RunsText = Set("system", "exec", "spawn", "eval")

  /** Methods of a model and of its queries that give one record. */
  private val GivesRecord = Set(
    "find",
    "find_by",
    "find_by!",
    "first",
    "first!",
    "last",
    "last!",
    "take",
    "take!",
    "create",
    "create!",
    "find_or_create_by",
    "find_or_create_by!",
    "find_or_initialize_by",
    "first_or_create",
    "first_or_create!",
    "first_or_initialize"
  )

  private val SendCalls = Set("send", "public_send", "__send__")

  /** The operators that are methods in Ruby, by the name the class declares them with. */
  private val OperatorMethods = List(
    Operators.addition             -> "+",
    Operators.subtraction          -> "-",
    Operators.multiplication       -> "*",
    Operators.division             -> "/",
    Operators.modulo               -> "%",
    Operators.exponentiation       -> "**",
    Operators.equals               -> "==",
    Operators.equals               -> "===",
    Operators.notEquals            -> "==",
    Operators.lessThan             -> "<",
    Operators.lessEqualsThan       -> "<=",
    Operators.greaterThan          -> ">",
    Operators.greaterEqualsThan    -> ">=",
    Operators.compare              -> "<=>",
    Operators.and                  -> "&",
    Operators.or                   -> "|",
    Operators.xor                  -> "^",
    Operators.arithmeticShiftRight -> ">>"
  )

  /** `==`, or `===`, which a `when` is written with in the graph. */
  private def equalityOf(call: Call): String =
      if call.code.contains("==") && !call.code.contains("===") then "==" else "==="

  /** `proc.call` */
  val ProcCall = "call"

  /** `User[id]` of a class that stands for a table. */
  val RecordLookup = "Sequel.Model.[]"

  /** What is called `name`, with the receiver at index 0 of `arguments`. */
  private case class Called(
    call: Call,
    name: String,
    arguments: List[Expression],
    anyArguments: Boolean = false
  )

  // what they make is given its methods by the program
  private val MadeInPlace =
      Set("Object", "BasicObject", "Class", "Module", "Struct", "OpenStruct", "Data")

  private val AssignedConstant = """(?:^|\.|::)([A-Z]\w*)$""".r

  private val MethodName = "[a-z_]\\w*[?!]?".r

  /** `a.b` or `b` where it is a value of its own: not the callee of a call and not assigned to. The
    * field is `@b`, or `b` inside of a longer chain and on a class that is named inside of itself.
    */
  private def isCallWithoutArguments(access: Call): Boolean =
      access.argumentOption(2).exists {
          case f: FieldIdentifier =>
              MethodName.matches(f.code) && f.canonicalName.stripPrefix("@") == f.code
          case _ => false
      } && !access._receiverIn.hasNext && !isAssigned(access)

  private def isAssigned(access: Call): Boolean = access._argumentIn.exists {
      case c: Call => c.name.startsWith(Operators.assignment) && access.argumentIndex == 1
      case _       => false
  }

  private class MethodIndex(cpg: Cpg, namesHeld: RubyNamesHeld):
    private val internal = cpg.method.isExternal(false).l

    /** `define_method(:name) { ... }` and `scope :name, -> { ... }`, by the class it is written in.
      * In `%w[start stop].each { |name| define_method(name) { ... } }` the block has each name.
      */
    private val defined: List[((String, String), String)] =
        definitions.flatMap { (call, ref, scope) =>
          val names = nameIn(call.argumentOption(1)).map(Set(_))
              .getOrElse(call.argumentOption(1).fold(Set.empty)(namesHeld.in))
          names.map(name => (scope, name) -> ref.methodFullName)
        }

    /** `define_method("run_#{step}") { ... }`: the pattern of its names */
    private lazy val definedByPattern: List[(String, Regex, String)] =
        definitions.flatMap { (call, ref, scope) =>
            call.argumentOption(1).collect {
                case name: Call if name.name == Operators.formatString =>
                    val parts = name.code.replaceAll("^:?\"|\"$", "").split("#\\{[^}]*\\}", -1)
                    (scope, parts.map(Regex.quote).mkString("\\w+").r, ref.methodFullName, parts)
            }.filter(_._4.exists(_.nonEmpty)).map((s, pattern, m, _) => (s, pattern, m))
        }

    /** `alias_method :new, :old`, by the class it is written in */
    private val aliases: Map[(String, String), String] =
        cpg.call.nameExact("alias_method", "alias_attribute").flatMap { call =>
            for
              name <- nameIn(call.argumentOption(1))
              old  <- nameIn(call.argumentOption(2))
              cls  <- typeAround(call)
            yield (cls, name) -> old
        }.toMap

    private def definitions: List[(Call, MethodRef, String)] =
        cpg.call.nameExact("define_method", "define_singleton_method", "scope").flatMap { call =>
            for
              ref <- call.argument.collectAll[MethodRef].l.lastOption
              cls <- typeAround(call).orElse(scopesOf(call).lastOption)
            yield (call, ref, cls)
        }.l

    /** The class or module around `node`. Each method has a type of its own, which is not meant. */
    private def typeAround(node: AstNode): Option[String] =
        scopesOf(node).map(_.stripSuffix(".<body>").stripSuffix("<class>"))
            .find(t => typesByFullName.contains(t) && !isMethod(t))

    private def nameIn(argument: Option[Expression]): Option[String] =
        argument.collect { case l: Literal => l.code.stripPrefix(":").replaceAll("[\"']", "") }

    private lazy val byScopeAndName: Map[(String, String), List[String]] =
        (internal.map(m => (declaringScope(m), m.name) -> m.fullName) ++ defined)
            .groupMap(_._1)(_._2)
    private lazy val byName: Map[String, List[String]] =
        byScopeAndName.toList.groupMap(_._1._2)(_._2).view.mapValues(_.flatten.distinct).toMap
    private lazy val methods         = internal.map(m => m.fullName -> m).toMap
    private lazy val types           = cpg.typeDecl.isExternal(false).l
    private lazy val typesByFullName = types.map(t => t.fullName -> t).toMap

    // a method's or type's enclosing scope, until AstLinkerPass links them
    private lazy val parentOf: Map[String, String] =
        (internal.map(m => m.fullName -> m.astParentFullName) ++
            types.map(t => t.fullName -> t.astParentFullName))
            .filter((child, parent) => parent.nonEmpty && parent != "<empty>" && parent != child)
            .toMap
    private lazy val typesByName: Map[String, List[TypeDecl]] = types.groupBy(_.name)

    /** The names of attributes, which are read where a method is called. */
    private lazy val attributes: Set[String] =
        cpg.call.name("attr_reader|attr_accessor|attribute").argument.collectAll[Literal]
            .code.map(_.stripPrefix(":")).toSet ++
            cpg.member.name.filter(n => n.startsWith("@")).map(_.dropWhile(_ == '@'))

    /** The scope a method belongs to: for `included do def run ... end end` the module. */
    private def declaringScope(method: Method): String =
      val parent = method.astParentFullName
      if !parent.contains("<lambda>") then parent
      else parent.split("\\.<lambda>", 2).head.stripSuffix(".<body>")

    private lazy val names = internal.map(_.name).toSet

    def declares(name: String): Boolean = names.contains(name)

    def isMethod(fullName: String): Boolean = methods.contains(fullName)

    def method(fullName: String): Option[Method] = methods.get(fullName)

    def calleesOf(called: Called): List[String] =
        candidatesOf(called).filterNot(isSeparate(_, called.call))

    private lazy val applications = new RubyApplications(cpg)

    private def isSeparate(callee: String, call: Call): Boolean =
        applications.areSeparate(fileIn(callee), fileOf(call))

    private def fileIn(fullName: String): String = fullName.takeWhile(_ != ':')

    private def candidatesOf(called: Called): List[String] =
      val receiver = called.arguments.find(_.argumentIndex == 0).orElse(
        called.arguments.headOption.filter(_ => called.call.name.startsWith("<operator>"))
      ).map(valueOf)
      val onSelf = receiver.forall(isSelf)
      val exact =
          if called.name == "initialize" then
            newIn(called.call).toList.flatMap(path =>
                ofTypes(typesAt(path), "initialize", isStatic = false)
            )
          else if JobStarters.contains(called.name) then
            receiver.flatMap(chainIn).toList.flatMap(path =>
                ofTypes(typesAt(path), "perform", isStatic = false)
            )
          else if QueueCalls.contains(called.name) &&
            receiver.flatMap(constantOf).exists(path => Queues.contains(path.last))
          then performOfQueued(called.arguments)
          else if called.name == "super" then superOf(called.call)
          else if onSelf then ofScopesAround(called.call, called.name)
          // `self.class.build(x)` in a method of an object
          else if receiver.exists(r => OwnClass.matches(r.code)) then
            typeAround(called.call).flatMap(typesByFullName.get).toList.flatMap(t =>
                ofTypes(t :: Nil, called.name, isStatic = true)
            )
          else
            receiver.toList.flatMap(r =>
                constantAt(r) match
                  case Some(path) if holdsObject(path) =>
                      ofTypes(
                        madeForConstant(path, fileOf(called.call)).flatMap(typesAt),
                        called.name,
                        isStatic = false
                      )
                  case Some(path) => ofTypes(typesAt(path), called.name, isStatic = true)
                  case None =>
                      variableName(r).flatMap(classIn(fileOf(r), _)) match
                        case Some(path) => ofTypes(typesAt(path), called.name, isStatic = true)
                        case None =>
                            ofTypes(madeTypes(r).flatMap(typesAt), called.name, isStatic = false)
            )
      val found = exact.distinct match
        case Nil if !onSelf && !RubyCoreMethods.contains(called.name) =>
            receiver.toList.flatMap(onRelation(_, called.name)).distinct
        case own => own
      if found.nonEmpty || called.name == "super" || called.name == "initialize" ||
        receiver.flatMap(constantOf).exists(!holdsObject(_))
      then found
      else
        theOnly(called, onSelf).filter(m =>
            onSelf || !methodsAround(called.call).contains(m) &&
                !receiver.exists(isOfLibrary) || methods.get(m).exists(isOnObject)
        ) match
          case Nil if !RubyCoreMethods.contains(called.name) => missing(receiver, called.call)
          case only                                          => only
    end candidatesOf

    /** `Redcarpet.new(text)`, where the program has no such class. Its methods are not those of the
      * program that have the same name.
      */
    private def isOfLibrary(receiver: Expression): Boolean =
      val classes = madeTypes(receiver)
      classes.nonEmpty && classes.forall(path =>
          typesAt(path).isEmpty && !assignedConstants.contains(path.last) &&
              !MadeInPlace.contains(path.last)
      )

    /** `Point` in `Point = Struct.new(:x) do ... end` */
    private lazy val assignedConstants: Set[String] =
        cpg.call.nameExact(Operators.assignment).flatMap(_.argumentOption(1)).flatMap(target =>
            AssignedConstant.findFirstMatchIn(target.code).map(_.group(1))
        ).toSet

    /** A query is made of calls, each on the result of the one before: in `User.active.named(x)`
      * and `account.users.named(x)` the last one is a method, or a scope, of the class `User`.
      */
    private def onRelation(receiver: Expression, name: String): List[String] =
        chainIn(receiver).toList.flatMap(path =>
            ofTypes(typesAt(path), name, isStatic = true)
        ) match
          case Nil =>
              val table = receiver.code.stripSuffix("()").split("\\.").last
              if !TableName.matches(table) then Nil
              else
                val one =
                    if table.endsWith("ies") then s"${table.dropRight(3)}y" else table.dropRight(1)
                ofTypes(
                  typesAt(one.split("_").map(_.capitalize).mkString :: Nil),
                  name,
                  isStatic = true
                )
          case own => own

    def isOnModel(call: Call): Boolean =
        call.argumentOption(0).map(valueOf).flatMap(constantAt).exists(path =>
            typesAt(path).flatMap(ancestorsOf).exists(
              _.inheritsFromTypeFullName.exists(n => Model.matches(n))
            )
        )

    /** `Resque.enqueue(ReportJob, id)` runs `ReportJob.perform(id)`, and
      * `Delayed::Job.enqueue(ReportJob.new(id))` the `perform` of the object.
      */
    private def performOfQueued(arguments: List[Expression]): List[String] =
        arguments.filter(_.argumentIndex > 0).map(valueOf).flatMap(a =>
            constantAt(a) match
              case Some(path) => ofTypes(typesAt(path), "perform", isStatic = true)
              case None       => ofTypes(madeTypes(a).flatMap(typesAt), "perform", isStatic = false)
        )

    /** What answers a call of a method the class does not have. */
    private def missing(receiver: Option[Expression], call: Call): List[String] =
        if !hasMethodMissing then Nil
        else if receiver.forall(isSelf) then
          val onClass =
              isSelfClass(scopesOf(call)) || scopesOf(call).exists(_.contains(ClassMethods))
          ofScopesAround(call, MethodMissing).filter(m =>
              onClass == (isOnClass(m) || m.contains(ClassMethods))
          )
        else
          receiver.toList.flatMap(r =>
              ofTypes(madeTypes(r).flatMap(typesAt), MethodMissing, isStatic = false)
          )

    private lazy val hasMethodMissing = internal.exists(_.name == MethodMissing)

    /** What a temporary stands for: `User` in `(<tmp-0> = User).find(x)`. */
    private def valueOf(receiver: Expression): Expression = receiver match
      case tmp: Identifier if tmp.name.startsWith("<tmp-") =>
          temporaries.getOrElse((fileOf(tmp), tmp.name), tmp)
      case chained: Call
          if chained.name == Operators.assignment &&
              chained.argumentOption(1).exists(_.code.startsWith("<tmp-")) =>
          chained.argumentOption(2).getOrElse(chained)
      case other => other

    private lazy val temporaries: Map[(String, String), Expression] =
        cpg.call.nameExact(Operators.assignment).filter(_.argument.size == 2).flatMap { a =>
            a.argument(1) match
              // the temporary of a new object is assigned the allocation, and is the object
              case tmp: Identifier if tmp.name.startsWith("<tmp-") =>
                  a.argument(2) match
                    case alloc: Call if alloc.name == Operators.alloc => None
                    case value => Some((fileOf(a), tmp.name) -> value)
              case _ => None
        }.toMap

    /** The one method of the project with this name that takes as many arguments. */
    private def theOnly(called: Called, onSelf: Boolean): List[String] =
        if RubyCoreMethods.contains(called.name) || !MethodName.matches(called.name) ||
          (!onSelf && attributes.contains(called.name))
        then Nil
        else
          byName.getOrElse(called.name, Nil).filterNot(isSeparate(_, called.call)).filter(m =>
              (called.anyArguments || methods.get(m).forall(takes(_, called.arguments))) &&
                  // a method written outside of any class is private to every object
                  (onSelf || !methods.get(m).exists(o =>
                      o.astParentFullName.endsWith("<main>") && !isOnObject(o)
                  ))
          ) match
            case single :: Nil => single :: Nil
            case _             => Nil

    /** `def server.run` and `class << server; def run` are methods of the one object. */
    private def isOnObject(method: Method): Boolean =
        isStatic(method) || method.fullName.contains(".class<<")

    private def takes(method: Method, arguments: List[Expression]): Boolean =
      val parameters = method.parameter.filter(p => p.index > 0 && !p.code.startsWith("&")).l
      val positional = arguments.count(a =>
          a.argumentIndex > 0 && a.argumentName.isEmpty && !a.isInstanceOf[MethodRef] &&
              !a.code.startsWith("&")
      )
      parameters.exists(_.isVariadic) ||
      positional <= parameters.size + (if arguments.exists(_.argumentName.isDefined) then 0 else 1)

    private def superOf(call: Call): List[String] =
        methodsAround(call).headOption.toList.flatMap { method =>
            methods.get(method).toList.flatMap(m =>
                typesByFullName.get(m.astParentFullName.stripSuffix("<class>")).toList
                    .flatMap(t => ancestorsOf(t).drop(1))
                    .iterator.map(t => declaredBy(t, m.name, isStatic(m))).find(_.nonEmpty)
                    .getOrElse(Nil)
            )
        }

    private def isSelfClass(scopes: List[String]): Boolean =
        scopes.flatMap(methods.get).find(!_.name.startsWith("<lambda>")).exists(m =>
            m.name == "<body>" || isStatic(m)
        )

    private def ofScopesAround(call: Call, name: String): List[String] =
      val scopes = scopesOf(call)
      // `self` is the class in `def self.run` and in the class body, and in the blocks there
      val onClass = isSelfClass(scopes)
      scopes.iterator.map { scope =>
          declared(scope, name, onClass) match
            case Nil =>
                typesByFullName.get(scope.stripSuffix("<class>")).toList
                    .flatMap(t => ofTypes(t :: Nil, name, onClass))
            case own => own
      }.find(_.nonEmpty).getOrElse(Nil)

    /** The methods by which subclasses answer a call that a class makes on itself, such as `target`
      * in `def call; visit(target); end`. None where there are too many to tell anything.
      */
    def overridesOf(call: Call, name: String): List[Method] =
        typeAround(call).toList.flatMap(cls =>
            overrides.getOrElseUpdate((cls, name), findOverrides(cls, name))
        ).flatMap(methods.get)

    /** Whether the class around the call, or what it inherits from, has the method. */
    def isMethodAround(call: Call): Boolean =
      val onClass = isSelfClass(scopesOf(call))
      ofScopesAround(call, call.name).flatMap(methods.get).exists(onClass || !isStatic(_))

    /** `run(x)`, `self.run(x)` and, in a method of the class itself, `new.run(x)` */
    def isOnSelf(call: Call): Boolean = call.argumentOption(0).map(valueOf).forall(r =>
        isSelf(r) || r.isInstanceOf[Block] && r.astChildren.isCall.nameExact("initialize")
            .exists(made => OwnNew.findPrefixOf(made.code).isDefined)
    )

    private val overrides = mutable.HashMap.empty[(String, String), List[String]]

    private def findOverrides(cls: String, name: String): List[String] =
      val own = scopeOf(cls)
      val found = scopesByName.getOrElse(name, Nil).flatMap(typesByFullName.get).filter(t =>
          scopeOf(t.fullName) != own && ancestorsOf(t).drop(1).exists(_.fullName == cls)
      )
      if found.sizeIs > Limits.RubyOverrides then Nil
      else
        found.flatMap(t => byScopeAndName((t.fullName, name)))
            .filterNot(m => methods.get(m).exists(isStatic))

    private lazy val scopesByName: Map[String, List[String]] =
        byScopeAndName.keysIterator.toList.groupMap(_._2)(_._1)

    /** Whether it is a method of the class itself, as `def self.run` is. */
    private def isStatic(method: Method): Boolean =
        method._modifierViaAstOut.exists(_.modifierType == ModifierTypes.STATIC)

    /** The methods `name` of a scope. A class can have two, one of its own and one of its objects.
      */
    private def declared(scope: String, name: String, isStatic: Boolean): List[String] =
        byScopeAndName.getOrElse((scope, name), Nil) match
          case several if several.sizeIs > 1 =>
              val fitting = several.filter(m => methods.get(m).exists(this.isStatic(_) == isStatic))
              if fitting.nonEmpty then fitting else several
          case one => one

    /** The methods `name` of each of these types, from the nearest ancestor that declares it. */
    private def ofTypes(types: List[TypeDecl], name: String, isStatic: Boolean): List[String] =
      val found = types.flatMap { t =>
        // an object does not have the methods of its class
        val declared = ancestorsOf(t).map(
          declaredBy(_, name, isStatic).filter(m => isStatic || !isOnClass(m))
        ).filter(_.nonEmpty)
        val fitting =
            if isStatic then
              declared.find(_.exists(isOnClass)).orElse(declared.find(_.exists(isExtension)))
            // a class that declares no constructor has an empty one in the graph, and is made
            // with the one it inherits
            else declared.find(m => name != "initialize" || m.exists(isWritten))
        fitting.orElse(declared.headOption).getOrElse(Nil)
      }
      // a class can be opened in several places, of which one declares the constructor
      if name == "initialize" && found.exists(isWritten) then found.filter(isWritten) else found

    /** A method of a class itself: `def self.run`, or `def run` in `class_methods do ... end`. */
    private def isOnClass(method: String): Boolean =
        methods.get(method).exists(m =>
            isStatic(m) || classMethodBlocks.exists(m.astParentFullName.startsWith)
        )

    /** The name of the constructor a class inherits from outside of the project, when neither the
      * class nor what it inherits from declares one.
      */
    def libraryConstructorOf(call: Call): Option[String] =
        for
          path <- newIn(call)
          cls  <- typesAt(path).find(t => !isSeparate(t.fullName, call))
          ancestors = ancestorsOf(cls)
          if !ancestors.exists(t => declaredBy(t, "initialize", isStatic = false).exists(takesAny))
          parent <- ancestors.flatMap(_.inheritsFromTypeFullName).find(n =>
              !typesByFullName.contains(n) && typesAt(n.split("\\.|::").toList).isEmpty
          )
        yield s"$parent.initialize"

    /** Whether it is more than the empty constructor the frontend adds to a class without one. */
    private def takesAny(constructor: String): Boolean =
        isWritten(constructor) || methods.get(constructor).exists(_.parameter.exists(_.index > 0))

    /** Whether the module that declares the method is one that classes are extended with. */
    private def isExtension(method: String): Boolean =
        methods.get(method).exists { m =>
          val module = m.astParentFullName.stripSuffix(".<body>").stripSuffix("<class>")
          module.endsWith(".ClassMethods") || extendedWith.contains(module)
        }

    private lazy val classMethodBlocks: List[String] =
        cpg.call.nameExact("class_methods").argument.collectAll[MethodRef].methodFullName.l

    private lazy val extendedWith: Set[String] =
        extensions.values.flatten.flatMap(n => typesAt(n.split("::").toList)).map(_.fullName).toSet

    private def isWritten(method: String): Boolean =
        methods.get(method).exists(_.code.startsWith("def "))

    private def declaredBy(t: TypeDecl, name: String, isStatic: Boolean): List[String] =
      val own = declared(t.fullName, name, isStatic) ++
          declared(s"${t.fullName}<class>", name, isStatic)
      if own.nonEmpty then own
      else
        aliases.get((t.fullName, name)).filter(_ != name).toList.flatMap(old =>
            byScopeAndName.getOrElse((t.fullName, old), Nil)
        ) ++ definedByPattern.collect {
            case (scope, pattern, method) if scope == t.fullName && pattern.matches(name) => method
        } ++ delegatedTo(t, name)

    /** `delegate :run, to: :engine` and `def_delegator :@engine, :run, :start`, by the class it is
      * written in and the name of the new method: the methods of what `@engine` or `engine` is.
      */
    private lazy val delegated: Map[(String, String), List[(Call, String, String)]] =
      def names(call: Call) =
          call.argument.filter(a => a.argumentIndex > 0 && a.argumentName.isEmpty)
              .l.sortBy(_.argumentIndex).flatMap(a => nameIn(Some(a)))
      val declared = cpg.call.nameExact(Delegators.toSeq*).l.flatMap { call =>
          (call.name, names(call)) match
            case ("delegate", methods) =>
                call.argument.find(_.argumentName.contains("to")).flatMap(a => nameIn(Some(a)))
                    .toList.flatMap(to => methods.map(m => (call, to, m, m)))
            case (name, to :: method :: rest) if name.endsWith("delegator") =>
                (call, to, method, rest.headOption.getOrElse(method)) :: Nil
            case (_, to :: methods) => methods.map(m => (call, to, m, m))
            case _                  => Nil
      }
      declared.flatMap { (call, to, method, name) =>
          typeAround(call).map(cls => (cls, name) -> (call, to, method))
      }.groupMap(_._1)(_._2)

    /** The method itself, or the one that the object delegates to in turn hands on to. */
    private def delegatedTo(t: TypeDecl, name: String, depth: Int = 0): List[String] =
        if depth > MaxDelegations then Nil
        else
          delegated.getOrElse((t.fullName, name), Nil).flatMap { (call, to, method) =>
              madeBy(fileOf(call), to).flatMap(typesAt).flatMap(ancestorsOf).iterator.map(target =>
                  declared(target.fullName, method, isStatic = false) match
                    case Nil => delegatedTo(target, method, depth + 1)
                    case own => own
              ).find(_.nonEmpty).getOrElse(Nil)
          }

    /** `Report.call(x)` runs the constructor of `Report` and its `call` when it inherits `def
      * self.call(...) = new(...).call`. There, `new` is of the class it is called on.
      */
    def calledThrough(call: Call, inherited: String): List[Method] =
        for
          method <- methods.get(inherited).toList
          path   <- call.argumentOption(0).map(valueOf).flatMap(constantAt).toList
          cls    <- typesAt(path)
          if !inherited.startsWith(s"${cls.fullName}.") && !inherited.startsWith(
            s"${cls.fullName}<"
          )
          made <- method.ast.collectAll[Call].filter(c =>
              c.name == "initialize" && OwnNew.findPrefixOf(c.code).isDefined
          ).take(1).l
          if namesPassed(made) == method.parameter.filter(_.index > 0).name.l
          onObject = method.ast.collectAll[Call].filter(c =>
              c.argument.exists(a => a.argumentIndex <= 1 && isMadeBy(a, made))
          ).flatMap(c => nameRead(c).orElse(Some(c.name))).l.distinct
          name   <- "initialize" :: onObject
          target <- ofTypes(cls :: Nil, name, isStatic = false).flatMap(methods.get)
        yield target

    private def isMadeBy(receiver: Expression, made: Call): Boolean =
        valueOf(receiver).ast.exists(_ == made)

    private def namesPassed(call: Call): List[String] =
        call.argument.filter(_.argumentIndex > 0).l.sortBy(_.argumentIndex)
            .map(a => a.argumentName.filter(_ == a.code).getOrElse(a.code.dropWhile("*&".contains)))

    /** The type and what it inherits from or includes, as far as the project declares it. */
    private def ancestorsOf(start: TypeDecl): List[TypeDecl] =
      val found = mutable.LinkedHashMap(start.fullName -> start)
      val work  = mutable.Queue(start)
      while work.nonEmpty && found.size < Limits.RubyAncestors do
        val next    = work.dequeue()
        val parents = next.inheritsFromTypeFullName ++ extensions.getOrElse(next.fullName, Nil)
        (parents.flatMap(n =>
            typesByFullName.get(n).toList match
              case Nil =>
                  val path = n.split("\\.|::").filter(_.nonEmpty).toList
                  val own  = scopeOf(next.fullName)
                  // the parent of `class Cart < Cart` in a module is another `Cart`
                  val around =
                      modulesAround(own).filter(m => path.mkString(s"$m.", ".", "") != own)
                  typesAt(nearest(path, around).getOrElse(path))
              case exact => exact
        ) ++ typesByFullName.get(s"${next.fullName}.ClassMethods")).foreach { t =>
            if !found.contains(t.fullName) &&
              !applications.areSeparate(fileIn(t.fullName), fileIn(start.fullName))
            then
              found.put(t.fullName, t)
              work.enqueue(t)
        }
      end while
      found.values.toList
    end ancestorsOf

    /** The modules whose methods become methods of a class itself, by `extend`. */
    private lazy val extensions: Map[String, List[String]] =
        cpg.call.nameExact("extend").flatMap { call =>
            for
              cls    <- typeAround(call).toList
              module <- call.argument.filter(_.argumentIndex > 0).map(valueOf).flatMap(constantOf)
            yield cls -> module.mkString("::")
        }.toList.groupMap(_._1)(_._2)

    private def typesAt(path: List[String]): List[TypeDecl] =
        if path.isEmpty then Nil
        else
          val name = path.dropWhile(_ == TopLevel).mkString(".", ".", "")
          typesByName.getOrElse(path.last, Nil).filter(t =>
              path.sizeIs == 1 || {
                  val own = scopeOf(t.fullName)
                  if path.head == TopLevel then own == name else own.endsWith(name)
              }
          )

    private def constantAt(e: Expression): Option[List[String]] =
        constantOf(e).map(resolved(_, e))

    private def chainIn(e: Expression): Option[List[String]] =
        constantInChain(e).map(resolved(_, e))

    /** The class that Ruby finds for a constant at `node`, as a path from the top level: that of
      * the nearest module around, or else that of an ancestor, or else that of the top level. The
      * path stays as it is when the project has none of these, as the class may be loaded in a way
      * that is not seen. `File` and the like are always there, so that they are no other class.
      */
    private def resolved(path: List[String], node: Expression): List[String] =
        if typesByName.contains(path.last) then declaredAt(path, node)
        else otherNames.getOrElse(path.last, path)

    /** `Client` of `Client = V2::Client` is another name of that class. */
    private lazy val otherNames: Map[String, List[String]] =
        cpg.call.nameExact(Operators.assignment).filter(_.argument.size == 2).flatMap { a =>
            for
              name <- ConstantName.findFirstMatchIn(a.argument(1).code).map(_.group(1))
              if !typesByName.contains(name)
              value = valueOf(a.argument(2))
            yield name -> constantOf(value).map(declaredAt(_, value)).filter(typesAt(_).nonEmpty)
        }.toList.groupMap(_._1)(_._2).collect { case (name, List(Some(path))) => name -> path }

    private def declaredAt(path: List[String], node: Expression): List[String] =
        if !typesByName.contains(path.last) then path
        else if isAbsolute(node) then TopLevel :: path
        else
          val around = modulesAround(scopesOf(node).headOption.map(scopeOf).getOrElse("")) ++
              typeAround(node).flatMap(typesByFullName.get).toList
                  .flatMap(ancestorsOf(_).drop(1)).map(t => scopeOf(t.fullName))
          nearest(path, around).getOrElse(if isOfCore(path, node) then TopLevel :: path else path)

    /** `.Shop.Cart` and `.Shop` for the first of them */
    private def modulesAround(scope: String): List[String] =
        Iterator.iterate(scope)(s => s.take(s.lastIndexOf('.').max(0))).takeWhile(_.nonEmpty).toList

    private def nearest(path: List[String], around: List[String]): Option[List[String]] =
      val name = path.mkString(".", ".", "")
      (around :+ "").map(_ + name).find(scopedNames.contains).map(found =>
          TopLevel :: found.split("\\.").filter(_.nonEmpty).toList
      )

    /** `.Shop.Cart` for `cart.rb:<main>.Shop0.Cart`. A module that a file opens again has a number
      * behind its name there.
      */
    private def scopeOf(fullName: String): String = scopes.getOrElseUpdate(
      fullName, {
          val start = fullName.indexOf(TopLevel)
          if start < 0 then ""
          else
            val (file, rest) = fullName.splitAt(start + TopLevel.length)
            rest.split("\\.").filter(_.nonEmpty).foldLeft((file, "")) {
                case ((before, names), part) =>
                    val full = s"$before.$part"
                    val name = typesByFullName.get(full).map(_.name).filter(part.startsWith)
                    (full, s"$names.${name.getOrElse(part)}")
            }._2
      }
    )

    private val scopes = mutable.HashMap.empty[String, String]

    // `::File`
    private def isAbsolute(node: Expression): Boolean =
        (node.code :: node._argumentIn.collectAll[Call].filter(
          _.name == Operators.assignment
        ).map(_.code).toList).exists(Absolute.findPrefixOf(_).isDefined)

    private lazy val scopedNames: Set[String] = types.map(t => scopeOf(t.fullName)).toSet

    private def isOfCore(path: List[String], node: Expression): Boolean =
        node.ast.collectAll[TypeRef].exists(t =>
            t.typeFullName == path.mkString("__core.", ".", "")
        )

    /** The classes that the variables of each file hold an object of. */
    private lazy val madeIn: Map[(String, String), Set[List[String]]] =
      val assigned = cpg.call.nameExact(Operators.assignment).filter(_.argument.size == 2)
          .filterNot(a => isNil(a.argument(2))).flatMap { a =>
              variableName(a.argument(1)).filterNot(_.startsWith("<tmp-")).map(name =>
                  (fileOf(a), name) -> a.argument(2)
              )
          }.toList
      def grouped(made: List[((String, String), List[String])]) =
          made.groupMap(_._1)(_._2).view.mapValues(_.toSet).toMap
      val direct = grouped(assigned.map((name, value) => name -> newOf(value).getOrElse(Nil)))
      // `report` in `Report.new.tap { |report| ... }`, unless another block has such a parameter
      val tapped = cpg.call.nameExact("tap", "then", "yield_self").flatMap { call =>
          for
            receiver <- call.argumentOption(0).map(valueOf).iterator
            made <- newOf(receiver).orElse(variableName(receiver).flatMap(v =>
                direct.get((fileOf(call), v))
            ).filter(_.sizeIs == 1).map(_.head)).iterator
            block <- call.argument.collectAll[MethodRef].flatMap(r => methods.get(r.methodFullName))
            parameter <- block.parameter.filter(_.index == 1)
          yield parameter -> made
      }.toList
      val ofTapped = tapped.map((p, _) => (fileOf(p), p.name)).toSet
      val others = if tapped.isEmpty then Nil
      else
        cpg.parameter.filterNot(p => tapped.exists(_._1 == p))
            .map(p => (fileOf(p), p.name)).filter(ofTapped.contains).map(_ -> Nil).l
      // `def initialize(mailer = Mailer.new); @mailer = mailer; end`
      grouped(tapped.map((p, made) => (fileOf(p), p.name) -> made) ++ others ++ assigned.map {
          case (name @ (file, _), value) =>
              val made = newOf(value).orElse(
                variableName(value).flatMap(v => direct.get((file, v))).filter(_.sizeIs == 1).map(
                  _.head
                )
              )
              name -> made.getOrElse(Nil)
      })
    end madeIn

    /** `Report` for `report_class`, a variable that is only assigned this class itself. */
    private def classIn(file: String, name: String): Option[List[String]] =
        classesIn.get((file, name)).filter(_.sizeIs == 1).map(_.head).filter(_.nonEmpty)

    private lazy val classesIn: Map[(String, String), Set[List[String]]] =
        cpg.call.nameExact(Operators.assignment).filter(a =>
            a.argument.size == 2 && !isNil(a.argument(2))
        ).flatMap(a =>
            variableName(a.argument(1)).filterNot(_.startsWith("<tmp-")).map(name =>
                (fileOf(a), name) -> constantAt(valueOf(a.argument(2)))
                    .filter(path => typesAt(path).nonEmpty).getOrElse(Nil)
            )
        ).toList.groupMap(_._1)(_._2).view.mapValues(_.toSet).toMap

    /** The classes of the objects that are assigned to constants, as by `CLIENT = Client.new`. */
    private lazy val madeForConstants: Map[String, List[(String, List[String])]] =
        cpg.call.nameExact(Operators.assignment).filter(_.argument.size == 2).flatMap { a =>
            ConstantName.findFirstMatchIn(a.argument(1).code).map(name =>
                name.group(1) -> (fileOf(a), newOf(a.argument(2)).getOrElse(Nil))
            )
        }.toList.groupMap(_._1)(_._2)

    /** Whether the constant names an object and no class or module. */
    private def holdsObject(path: List[String]): Boolean =
        madeForConstants.contains(path.last) && typesAt(path).isEmpty

    /** The class of the constant, which is the one of this file when several have the name. */
    private def madeForConstant(path: List[String], file: String): List[List[String]] =
      val all  = madeForConstants(path.last)
      val here = all.filter(_._1 == file)
      (if here.nonEmpty then here else all).map(_._2).distinct match
        case single :: Nil if single.nonEmpty => single :: Nil
        case _                                => Nil

    /** The classes that the methods of each file return an object of: `@client ||= Client.new` */
    private lazy val returnedIn: Map[(String, String), Set[List[String]]] =
        cpg.ret.flatMap { r =>
            for
              method <- methodsAround(r).headOption.flatMap(methods.get)
              value  <- r.astChildren.collectAll[Expression].l.headOption.filterNot(isNil)
            yield
              val made = value match
                case a: Call if a.name == Operators.assignment =>
                    a.argumentOption(2).flatMap(newOf)
                case v => newOf(v).orElse(variableName(v).toList.flatMap(name =>
                        madeIn.getOrElse((fileOf(r), name), Set.empty)
                    ).headOption)
              (fileOf(r), method.name) -> made.getOrElse(Nil)
        }.toList.groupMap(_._1)(_._2).view.mapValues(_.toSet).toMap

    private def isNil(e: Expression): Boolean = e match
      case l: Literal => l.code == "nil"
      case _          => false

    /** The class of `name`, a variable or a method without arguments, when it only has one. */
    private def madeBy(file: String, name: String): List[List[String]] =
        List(
          madeIn.get((file, name)),
          returnedIn.get((file, name)),
          Option.when(attributes.contains(name))(name).flatMap(n => madeIn.get((file, s"@$n")))
        ).flatten.headOption.toList.flatMap(_.toList match
          // another value is assigned too, and it may be of any class
          case single :: Nil if single.nonEmpty => single :: Nil
          case _                                => Nil
        )

    private def madeTypes(receiver: Expression): List[List[String]] =
        receiver match
          case c: Call if c.name == Operators.assignment =>
              c.argumentOption(2).toList.flatMap(
                madeTypes
              )
          case e =>
              newOf(e).toList match
                case Nil =>
                    variableName(e).orElse(ownMethod(e)).toList.flatMap(madeBy(fileOf(e), _)) match
                      case Nil  => ofChain(e, madeTypes(_).headOption).toList ++ madeByClass(e)
                      case made => made
                case made => made

    /** The class of what a method of a class itself returns, as `Client.build(x)` does. */
    private def madeByClass(e: Expression): List[List[String]] =
        (e match
          case c: Call if c.name == Operators.fieldAccess =>
              nameRead(c).zip(c.argumentOption(1))
          case c: Call => c.argumentOption(0).map(c.name -> _)
          case _       => None
        ).toList.flatMap((name, receiver) =>
            constantAt(valueOf(receiver)).toList.flatMap(path =>
                ofTypes(typesAt(path), name, isStatic = true)
            )
        ) match
          case single :: Nil =>
              returnedIn.getOrElse((fileIn(single), methods(single).name), Set.empty).toList match
                case made :: Nil if made.nonEmpty => made :: Nil
                case _                            => Nil
          case _ => Nil

    /** `Report.new(x)`, which the frontend writes as a block of an allocation and a call. */
    private def newOf(e: Expression): Option[List[String]] = e match
      case b: Block => b.astChildren.collectAll[Call].find(_.name == "initialize").flatMap(newIn)
      // the one object of a class that includes `Singleton`
      case c: Call => Instance.findFirstMatchIn(c.code)
              .map(m => resolved(m.group(1).split("::").toList, c))
              .orElse(ofChain(c, newOf)).orElse(recordOf(c))
      case _ => None

    /** `User` for `User.find(id)` and `User.where(a).first`, which give one of the records. */
    private def recordOf(query: Call): Option[List[String]] =
      val (name, receiver) =
          if query.name == Operators.fieldAccess then (nameRead(query), query.argumentOption(1))
          else (Some(query.name), query.argumentOption(0))
      receiver.filter(_ => name.exists(GivesRecord.contains)).map(valueOf).flatMap(chainIn)
          .filter(path =>
              typesAt(path).flatMap(ancestorsOf).exists(
                _.inheritsFromTypeFullName.exists(n => Model.matches(n))
              )
          )

    /** The class of `query.where(a)` where `where` ends with `self`, as the methods of a builder
      * do. `classOf` tells the class of the receiver.
      */
    private def ofChain(
      e: Expression,
      classOf: Expression => Option[List[String]]
    ): Option[List[String]] = e match
      case access: Call if access.name == Operators.fieldAccess =>
          for
            name     <- access.argumentOption(2).collect { case f: FieldIdentifier => f.code }
            receiver <- access.argumentOption(1).map(valueOf)
            cls      <- classOf(receiver) if givesSelf(cls, name)
          yield cls
      case call: Call if !call.name.startsWith("<operator>") =>
          for
            receiver <- call.argumentOption(0).map(valueOf).filterNot(isSelf)
            cls      <- classOf(receiver) if givesSelf(cls, call.name)
          yield cls
      case _ => None

    /** This looks at the class and its ancestors only. To find what the class delegates to, the
      * classes of variables have to be known, and they are being worked out here.
      */
    private def givesSelf(cls: List[String], name: String): Boolean =
        typesAt(cls).flatMap(ancestorsOf).iterator
            .flatMap(t => byScopeAndName.get((t.fullName, name)))
            .nextOption().getOrElse(Nil).flatMap(methods.get).filterNot(isStatic) match
          case Nil => GivesSelf.contains(name)
          case own => own.forall { m =>
                val returned = m.ast.isReturn.l
                returned.nonEmpty && returned.forall(_.astChildren.code.l == List("self"))
              }

    /** The class a call of a constructor names. `new(x)`, in `def self.call(x)`, is of the class
      * around it.
      */
    private def newIn(constructor: Call): Option[List[String]] =
        New.findPrefixMatchOf(constructor.code)
            .map(m => resolved(m.group(1).split("::").toList, constructor)).orElse(
              NewOfVariable.findPrefixMatchOf(constructor.code)
                  .flatMap(m => classIn(fileOf(constructor), m.group(1)))
            ).orElse(
              if OwnNew.findPrefixOf(constructor.code).isEmpty then None
              else
                typeAround(constructor).map(t =>
                    resolved(typesByFullName(t).name :: Nil, constructor)
                )
            )

    private def fileOf(node: AstNode): String =
        methodsAround(node).headOption.map(m => m.takeWhile(_ != ':')).getOrElse("")

    /** The full names of the scopes around `node`, innermost first: each enclosing method, class,
      * module and the file's `<main>`. This runs before AstLinkerPass hangs methods and types under
      * their parents, so past the node's own method the chain follows their AST_PARENT_FULL_NAME.
      */
    private def scopesOf(node: AstNode): List[String] =
        methodsAround(node).flatMap(own =>
            // bounded: a malformed parent chain could loop
            Iterator.iterate(Option(own))(_.flatMap(parentOf.get)).takeWhile(_.isDefined).take(64)
                .flatten
        ).distinct

    private def methodsAround(node: AstNode): List[String] =
        Iterator
            .iterate(Option(node))(_.flatMap(_._astIn.collectFirst { case p: AstNode => p }))
            .takeWhile(_.isDefined)
            .flatten
            .collectFirst { case m: Method => m.fullName }
            .toList
  end MethodIndex

  private val Delegators = Set(
    "delegate",
    "def_delegator",
    "def_delegators",
    "def_instance_delegator",
    "def_instance_delegators"
  )
  private val OwnClass = "(?:self\\.)?class".r
  // what a module with class methods calls them by convention
  private val ClassMethods = ".ClassMethods."
  // a method can be delegated in a circle
  private val MaxDelegations = 4

  /** Whether the method does nothing but return an attribute, as those of `attr_reader` do. */
  private def isReader(method: Method): Boolean =
      // the control flow is not known yet
      method.ast.isReturn.l match
        case List(returned) => returned.code.startsWith("@") && method.ast.isCall.size == 1
        case _              => false

  /** Methods of every object that return the object, or one like it. */
  private val GivesSelf     = Set("tap", "freeze", "dup", "clone", "itself")
  private val MethodMissing = "method_missing"

  /** What ActiveJob, Sidekiq and Resque run a job's `perform` with, now or later. */
  private val JobStarters = Set(
    "perform_later",
    "perform_now",
    "perform_async",
    "perform_in",
    "perform_at",
    "perform_inline",
    "perform_sync"
  )

  private val QueueCalls = Set("enqueue", "enqueue_to", "enqueue_in", "enqueue_at")
  private val Queues     = Set("Resque", "Job")

  private val TableName = "[a-z]\\w*s".r
  private val Model     = """(?:.*\W)?(?:Model|ApplicationRecord|ActiveRecord\W+Base)\b.*""".r

  private def isSelf(e: Expression): Boolean = e match
    case i: Identifier => i.name == "self"
    case _             => false

  private def variableName(e: Expression): Option[String] = e match
    case i: Identifier => Some(i.name)
    case c: Call if c.name == Operators.fieldAccess && c.argumentOption(1).exists(isSelf) =>
        c.argumentOption(2).collect { case f: FieldIdentifier if f.code.startsWith("@") => f.code }
    case _ => None

  /** `client`, the method, in `client.get(url)` */
  private def ownMethod(e: Expression): Option[String] = e match
    case c: Call if c.argumentOption(1).exists(isSelf)                         => nameRead(c)
    case c: Call if c.argument.size == 1 && c.argumentOption(0).exists(isSelf) => Some(c.name)
    case _                                                                     => None

  /** `b` in `a.b` */
  private def nameRead(access: Call): Option[String] =
      if access.name != Operators.fieldAccess then None
      else access.argumentOption(2).collect { case f: FieldIdentifier => f.code }

  // `Benefits`, `Admin::User` and, as the value of a temporary, `(<tmp-0> = Benefits)`
  private val Constant =
      """^(?:\(<tmp-\d+> = )?(?:self(?:\.|::))?(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)\)?$""".r
  private val New = """^(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)\.new\b""".r
  private val Instance =
      """^(?:\(<tmp-\d+> = )?(?:self\.)?(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)\)?\.instance$""".r
  private val NewOfVariable = """^(@{0,2}[a-z_]\w*)\.new\b""".r
  private val OwnNew        = """^(?:self\.)?new\b""".r

  private def constantOf(e: Expression): Option[List[String]] = e match
    case c: Call if c.name == Operators.assignment =>
        c.argumentOption(2).flatMap(constantOf).orElse(constantIn(c.code))
    case e => constantIn(e.code)

  private def constantIn(code: String): Option[List[String]] =
      Constant.findFirstMatchIn(code).map(_.group(1).split("::").toList)

  /** `ReportJob` in `ReportJob.set(wait: 5)` */
  private def constantInChain(e: Expression): Option[List[String]] =
      constantOf(e).orElse(
        Chain.findFirstMatchIn(e.code).map(_.group(1).split("::").toList)
      )

  private val TopLevel = "<main>"

  private val Absolute = """^(?:\(?<tmp-\d+> = )*::""".r

  private val ConstantName = """^(?:self\.)?([A-Z]\w*)$""".r

  private val Chain = """^(?:\(<tmp-\d+> = )*(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)\)?\.""".r
end RubyCallLinker
