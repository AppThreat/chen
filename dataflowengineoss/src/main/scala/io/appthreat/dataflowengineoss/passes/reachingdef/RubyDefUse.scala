package io.appthreat.dataflowengineoss.passes.reachingdef

import io.appthreat.x2cpg.frontendspecific.ruby2atom.{RubyCallLinker, RubyCoreMethods}
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.{ArgumentBinding, RubyBlocks}

/** What the methods of Ruby's own classes do with their receiver and arguments, as far as the calls
  * of a method are concerned that the project does not define. Ruby's strings, arrays and hashes
  * have many methods that return a new object and only some that change the one they are called on.
  */
private[dataflowengineoss] object RubyDefUse:

  /** The code of an expression without the temporaries of a chain, each of which has a number of
    * its own: `a.b.c` is `(<tmp-0> = a.b).c` at one place and `(<tmp-1> = a.b).c` at the next.
    */
  def textOf(expression: Expression): String =
    val code = expression.code
    if code.contains("<tmp-") && ArgumentBinding.isRuby(expression) then
      Temporary.replaceAllIn(code, "")
    else code

  private val Temporary = """<tmp-\d+> = """.r

  /** `<tmp-0> = a.b`, the first part of a chain. */
  def isTemporary(call: Call): Boolean =
      call.name == Operators.assignment && OfChain.findPrefixOf(call.code).isDefined &&
          ArgumentBinding.isRuby(call)

  // `<tmp-p0>` holds a value of `a, b = b, a`
  private val OfChain = """<tmp-\d""".r

  /** The attribute or element that a call changes in place: `cart.items` in `cart.items << item`,
    * where `variable` is the temporary that stands for it. What a method such as `dup` returns is a
    * new object.
    */
  def changedPlace(variable: Identifier): Option[Call] =
      if variable.argumentIndex != 0 || !variable.name.startsWith("<tmp-") then None
      else
        variable._argumentIn.collectFirst { case c: Call => c }.iterator
            .flatMap(_._receiverOut).collect { case access: Call => access }
            .flatMap(_.argumentOption(1)).collectFirst {
                case a: Call if isTemporary(a) => a
            }.filter(_.argumentOption(1).exists(_.code == variable.code))
            .flatMap(_.argumentOption(2)).collect {
                case place: Call if isPlace(place) => place
            }

  private def isPlace(place: Call): Boolean = place.name match
    case Operators.indexAccess => true
    case Operators.fieldAccess =>
        place.argumentOption(2).exists(f =>
            f.code == "first" || f.code == "last" || !RubyCoreMethods.givesNewValue(f.code)
        )
    case name => isResolved(place) && !place.argument.exists(_.argumentIndex > 0)

  /** The objects around the one that `access` reads a part of, from the inside: `a.b` and `a` of
    * `a.b.c.d`.
    */
  def outerObjects(access: Call): List[Expression] =
      objectOf(access).toList.flatMap(around)

  private def around(inner: Expression): List[Expression] =
      inner match
        case access: Call
            if access.name == Operators.fieldAccess || access.name == Operators.indexAccess =>
            objectOf(access).filterNot(isSelf).toList.flatMap(o => o :: around(o))
        case _ => Nil

  /** The object that `access` reads a part of, and those around it. */
  def objectsAround(access: Call): List[Expression] =
      objectOf(access).filterNot(isSelf).toList ++ outerObjects(access)

  /** Whether the expression is what a plain assignment gives a new value. */
  def isAssigned(target: Expression): Boolean =
      target.argumentIndex == 1 && target._argumentIn.exists {
          case c: Call => c.name == Operators.assignment
          case _       => false
      }

  def hasComputedKey(access: Call): Boolean =
      access.name == Operators.indexAccess && fixedKey(access).isEmpty

  /** `list.clear` */
  def emptiesReceiver(access: Call): Boolean =
      access.name == Operators.fieldAccess && nameOf(access) == "clear"

  /** Whether `receiver` is given a new content, as `text` is by `text.replace(other)`. */
  def isReplaced(receiver: StoredNode): Boolean = receiver match
    case e: Expression if e.argumentIndex == 0 =>
        e._argumentIn.exists {
            case c: Call => c.name == "replace" && c.argument.size == 2 && !isResolved(c)
            case _       => false
        }
    case _ => false

  /** Whether the two are written in one call. */
  def isSameCall(a: StoredNode, b: StoredNode): Boolean =
      a._argumentIn.hasNext && a._argumentIn.toList == b._argumentIn.toList

  private def objectOf(access: Call): Option[Expression] =
      access.argumentOption(1).flatMap {
          case held: Call if isTemporary(held) => held.argumentOption(2)
          case written                         => Some(written)
      }

  /** Whether `base` is only read for one of its attributes or elements that is named there, as
    * `config.mail` is in `config.mail.host`, and `definition`, which writes a part of it, writes
    * another or has the same text.
    */
  def isOtherPart(base: Expression, definition: Call): Boolean =
      partRead(base).exists(part =>
          definition.name == part.name && nameOfPart(definition).isDefined &&
              nameOfPart(part).isDefined
      )

  private def partRead(base: Expression): Option[Call] =
      base._argumentIn.collectFirst {
          case held: Call if isTemporary(held) && base.argumentIndex == 2 =>
              held._argumentIn.collectFirst { case c: Call => c }
          case access: Call if base.argumentIndex == 1 => Some(access)
      }.flatten.filterNot(_._receiverIn.hasNext)

  private def nameOfPart(access: Call): Option[String] =
      access.argumentOption(2).filter(_ =>
          access.name == Operators.fieldAccess || access.name == Operators.indexAccess
      ).flatMap {
          case key: Literal => fixedKey(access)
          case field: FieldIdentifier
              if !RubyCoreMethods.givesNewValue(field.code) && field.code != "attributes" =>
              Some(field.code)
          case _ => None
      }

  /** `name` for `user.name`, unless that is a method of Ruby's own classes or of the program. */
  def attributeOf(access: Call): Option[String] =
      if access._receiverIn.hasNext || isResolved(access) then None
      else
        access.argumentOption(2).collect {
            case f: FieldIdentifier
                if access.name == Operators.fieldAccess && f.code.headOption.exists(c =>
                    c.isLower || c == '_'
                ) && !RubyCoreMethods.givesNewValue(f.code) &&
                    f.code != "attributes" =>
                f.code
        }

  /** The key of `list[0]` or `row[:name]`. Any element may be meant by `list[-1]`, `list[0, 2]` and
    * a key that is computed.
    */
  def fixedKey(access: Call): Option[String] =
      if access.argument.exists(_.argumentIndex > 2) then None
      else
        access.argumentOption(2).collect {
            case key: Literal if !key.code.startsWith("-") && !key.code.contains("..") => key.code
        }

  /** Whether two accesses to elements of one object, which are written in different ways, can be
    * about the same element.
    */
  def mayBeSameElement(a: Call, b: Call): Boolean =
      a.name == Operators.indexAccess && b.name == Operators.indexAccess &&
          (fixedKey(a).isEmpty || fixedKey(b).isEmpty) &&
          objectOf(a).map(textOf).exists(objectOf(b).map(textOf).contains)

  /** `dup` of `user.dup`, which has the attributes of `user` */
  def isCopy(name: String): Boolean = Copies.contains(name)

  /** `to_json` of `user.to_json`, which depends on all attributes of `user` */
  def isMadeOfWhole(name: String): Boolean = name.startsWith("to_") || MadeOfWhole.contains(name)

  private val Copies      = Set("dup", "clone", "deep_dup", "itself", "freeze")
  private val MadeOfWhole = Set("inspect", "as_json", "attributes", "serializable_hash")

  /** Whether the object as a whole is used, rather than a part of it. */
  def isWhole(use: Expression): Boolean =
      partRead(use).forall(c => !isOperator(c.name)) && !use._receiverIn.hasNext

  /** Names beside those that end in `!` whose calls change what they are called on. */
  private val ChangesReceiver = Set(
    "<<",
    "append",
    "push",
    "unshift",
    "insert",
    "concat",
    "replace",
    "prepend",
    "store",
    "update",
    "write",
    "puts",
    "print",
    "printf",
    "putc",
    "fill",
    "add",
    "assign_attributes",
    "set",
    "put",
    "initialize",
    "instance_variable_set",
    "update_attribute",
    "update_attributes",
    "set_body",
    "deep_merge",
    "build",
    "data",
    "body",
    "config",
    "configure",
    "url",
    "from",
    "select"
  )

  /** Calls that add to a class or module, which holds values of its own only there: `Cache << x`.
    * The class itself is the same after `Event.create(name: x)`.
    */
  private val AddsToClass =
      Set(
        "<<",
        "append",
        "push",
        "unshift",
        "concat",
        "store",
        "write",
        "set",
        Operators.assignment
      )

  private val OnClass = """^\(<tmp-\d+> = (?:::)?(?:\w+::)*[A-Z]\w*[a-z]\w*\)""".r

  /** Calls that send something off and leave their receiver, the request or the response. */
  private val LeavesReceiver = Set("redirect", "render", "halt")

  /** Calls that fill an argument, `io.read(size, buffer)`. */
  private val ChangesArguments =
      Set("read", "readpartial", "sysread", "read_nonblock", "recv", "recvfrom", "pread")

  /** Calls whose result says something about a value and holds none of it: a number, a digest. */
  private val HoldsNothing = Set(
    "to_i",
    "to_f",
    "to_r",
    "to_c",
    "to_d",
    "length",
    "size",
    "count",
    "bytesize",
    "hash",
    "object_id",
    "ord",
    "hex",
    "oct",
    "class",
    "index",
    "rindex",
    "find_index",
    "hexdigest",
    "base64digest",
    "hexdigest!",
    "Integer",
    "Float",
    "Rational",
    "Complex",
    "BigDecimal",
    "=~",
    "!~",
    "<=>",
    "casecmp",
    "=="
  )

  /** Calls whose first argument is the name of a method. */
  private val TakesName = Set("send", "public_send", "__send__", "try")

  /** Calls on a text or a list whose first argument is a size. */
  private val TakesSize = Set(
    "ljust",
    "rjust",
    "center",
    "first",
    "last",
    "take",
    "drop",
    "truncate",
    "sample",
    "rotate"
  )

  /** Calls on a text whose first argument is what they look for in it. */
  private val LooksFor =
      Set("sub", "gsub", "sub!", "gsub!", "delete_prefix", "delete_suffix", "chomp", "split")

  /** Calls that read a hash or an array by some of their arguments. */
  private val ReadsByKey: Map[String, Expression => Boolean] = Map(
    "fetch"     -> (_.argumentIndex == 1),
    "dig"       -> (_.argumentIndex > 0),
    "values_at" -> (_.argumentIndex > 0),
    "slice"     -> (_.argumentIndex > 0),
    "except"    -> (_.argumentIndex > 0)
  )

  private val ReadsDate =
      """(?:\(<tmp-\d+> = )?(?:::)?(?:Time|Date|DateTime|Time\.zone)\)?\.(?:parse|strptime|iso8601|at)\b""".r

  private val Comparisons = Set(
    Operators.equals,
    Operators.notEquals,
    Operators.lessThan,
    Operators.lessEqualsThan,
    Operators.greaterThan,
    Operators.greaterEqualsThan,
    Operators.logicalNot,
    Operators.compare
  )

  /** `|=` and `^=` are written `<operators>.assignmentOr` and `<operators>.assignmentXor`. */
  def isOperator(name: String): Boolean = name.startsWith("<operator")

  def isAssignment(name: String): Boolean =
      name.startsWith(Operators.assignment) || name.startsWith("<operators>.assignment")

  private def findsRecord(name: String): Boolean =
      name == "find" || name == "with_pk" || name == "with_pk!" || name == "find_by" || name == "find_by!" || name
          .startsWith("find_by_") &&
          name != "find_by_sql"

  /** The name of what a call calls: a call without arguments is written as a field access. */
  def nameOf(call: Call): String =
      if call.name != Operators.fieldAccess then call.name
      else
        call.argumentOption(2).collect {
            case f: FieldIdentifier if f.code.headOption.exists(_.isLower) => f.code
        }.getOrElse("")

  /** `text.strip`, which is written as a field access, is a call of a method of Ruby's own. */
  def isCallOnValue(access: Call): Boolean =
      access.argumentOption(1).exists {
          case i: Identifier => i.name != "self"
          case _             => true
      } && RubyCoreMethods.contains(nameOf(access))

  /** How many calls deep a change that a method makes is looked for. */
  private val MaxCalls = 3

  /** Whether a method changes what it was given, as by `list << x`, or hands it to one that does.
    */
  def isChanged(param: MethodParameterOut, calls: Int = MaxCalls): Boolean =
      param._reachingDefIn.exists {
          case written: Expression =>
              written.method != param.method || written._argumentIn.exists {
                  case call: Call if isAssignment(call.name) => written.argumentIndex == 1
                  case call: Call if isResolved(call) =>
                      calls > 0 && isChangedByCallee(written, calls - 1)
                  case _ => written.argumentIndex == 0
              }
          case _ => false
      }

  /** Whether a method of the program that is given `argument` changes it. */
  def isChangedByCallee(argument: Expression): Boolean = isChangedByCallee(argument, MaxCalls)

  private def isChangedByCallee(argument: Expression, calls: Int): Boolean =
      argument._argumentIn.collect { case c: Call => c }.flatMap(_._callOut).collect {
          case m: Method if !m.isExternal => m
      }.exists(m =>
          ArgumentBinding.parametersBound(argument, m.parameter.l).flatMap(_.asOutput)
              .exists(isChanged(_, calls))
      )

  def isResolved(call: Call): Boolean =
      call._callOut.exists {
          case m: Method => !m.isExternal
          case _         => false
      }

  /** `system(command) ? 1 : 2` takes nothing of the result of the call, which is given `command`
    * all the same.
    */
  def isGivenItsArguments(node: StoredNode): Boolean = node match
    case call: Call =>
        (!call.name.startsWith("<operator>") || call.argumentIndex == 1 && call.inCall.exists(
          _.name == Operators.conditional
        )) && ArgumentBinding.isRuby(call)
    case _ => false

  /** Whether the result of the call holds nothing of its receiver and arguments. */
  def holdsNothing(node: StoredNode): Boolean = node match
    case call: Call =>
        val name = nameOf(call)
        Comparisons.contains(name) || name == "defined" && call.code.startsWith("defined?") ||
        call.name == Operators.indexAccess && isObjectOfServer(
          call
        ) ||
        // `ids.map(&:to_i)`
        (name == "map" || name == "collect") && call.argumentOption(1).exists(a =>
            a.code.headOption.contains(':') && HoldsNothing.contains(a.code.drop(1))
        ) ||
        // a date, whatever text it is read from
        name != Operators.fieldAccess && ReadsDate.findPrefixOf(call.code).isDefined ||
        writesNumbers(call, name) && !isResolved(call) ||
        // `post.created_at.strftime("%d.%m.%Y")`
        name == "strftime" && call.argumentOption(1).exists(_.isInstanceOf[Literal]) &&
        !isResolved(call) ||
        // the response of a Rack application
        name == "call" && call.argument.exists(a => a.argumentIndex == 1 && a.code == "env") &&
        !isResolved(call) ||
        (HoldsNothing.contains(name) || name.length > 1 && name.endsWith("?")) && !isResolved(call)
    case _ => false

  /** `format("%05d", id)` and `"%d" % id` write digits or fail. */
  private def writesNumbers(call: Call, name: String): Boolean =
      (name == "format" || name == "sprintf" || name == Operators.modulo) &&
          call.argumentOption(1).exists {
              case text: Literal =>
                  val written = Directive.findAllMatchIn(text.code).map(_.group(1)).toList
                  written.nonEmpty && written.forall("dixXobfeEgG%".contains(_))
              case _ => false
          }

  private val Directive = """%(?:<\w+>)?[-+ #0-9.*$]*(?:<\w+>)?([a-zA-Z%{])""".r

  /** `request.env["warden"]`: the environment of Rack also holds objects of the application and its
    * middleware.
    */
  private def isObjectOfServer(access: Call): Boolean =
      access.argumentOption(1).exists(_.code.matches("(?:.*\\.)?env")) &&
          access.argumentOption(2).exists {
              case key: Literal => ServerObject.matches(key.code)
              case _            => false
          }

  private val ServerObject =
      """['"](?!rack\.(?:input|request|session)|omniauth)[a-z][\w.]*['"]""".r

  /** `@name` and `NAME` are read off `self`. What the variable holds is what was assigned to it, in
    * this method or in another one, and RubySharedValuePass links these. The rest of the object is
    * not part of it.
    */
  def isReadOfField(from: StoredNode, to: StoredNode): Boolean =
      to match
        case access: Call if access.name == Operators.fieldAccess =>
            (from match
              case i: Identifier        => i.name == "self"
              case p: MethodParameterIn => p.name == "self"
              case _                    => false
            ) && access.argumentOption(2).exists {
                case f: FieldIdentifier => f.code.headOption.exists(c => c == '@' || c.isUpper)
                case _                  => false
            }
        case _ => false

  private def isSelf(e: Expression): Boolean = e match
    case i: Identifier => i.name == "self"
    case _             => false

  /** Whether all that a method of the program does is to return an instance variable. */
  private def isReader(call: Call): Boolean =
    val called = call._callOut.collect { case m: Method => m }.toList
    called.nonEmpty && called.forall(_.astChildren.collectAll[Block].astChildren.l match
      case (only: Return) :: Nil =>
          only.astChildren.collectFirst { case c: Call => c }.exists(c =>
              c.name == Operators.fieldAccess &&
                  c.argumentOption(2).exists(_.code.startsWith("@"))
          )
      case _ => false
    )

  /** Whether the call is one that is known to change what it is called on: `list << x` */
  def changesReceiver(call: Call): Boolean =
      call.name.endsWith("!") || ChangesReceiver.contains(call.name)

  /** Whether `argument` is the same after the call it is an argument of. */
  def isUnchangedByCall(argument: Expression): Boolean =
      argument._argumentIn.collectFirst { case c: Call => c }.exists { call =>
          // the instance variables and attributes set before the call keep what they hold
          if argument.argumentIndex == 0 && isSelf(argument) && !isOperator(call.name) then true
          else if argument.argumentIndex == 0 && !isOperator(call.name) &&
            OnClass.findPrefixOf(call.code).isDefined
          then !AddsToClass.contains(call.name)
          else if argument.argumentIndex == 0 && isReader(call) then true
          // `[a, b]`, `a && b` and the `a` of `b = a` are only read
          else if isOperator(call.name) then
            !(isAssignment(call.name) && argument.argumentIndex == 1) && call.name != Operators.fieldAccess &&
            call.name != Operators.indexAccess
          else if isResolved(call) then false
          else if argument.argumentIndex == 0 && LeavesReceiver.contains(call.name) then true
          else if argument.argumentIndex == 0 then
            !changesReceiver(call) &&
            (RubyCoreMethods.contains(call.name) || call.name.endsWith("?"))
          else !ChangesArguments.contains(call.name)
      }

  /** Whether a value passes from `from`, an argument of `call`, to `to`, the result of the call or
    * another argument, as far as the block of the call is concerned.
    */
  def passes(from: StoredNode, to: StoredNode, call: Call): Boolean =
    lazy val block = call._argumentOut.exists {
        case ref: MethodRef => RubyBlocks.isBlockOf(ref, call)
        case _              => false
    }
    from match
      case ref: MethodRef if RubyBlocks.isBlockOf(ref, call) =>
          !isResolved(call) && (to match
            case result: Call if result == call =>
                RubyBlocks.returnsBlockValue(call) || RubyBlocks.endsCall(ref)
            case receiver: Expression =>
                // `text.sub!(/x/) { v }` puts the value of the block into the text
                receiver.argumentIndex == 0 && (RubyBlocks.fillsNewObject(call) ||
                    call.name.endsWith("!") && RubyBlocks.returnsBlockValue(call))
            case _ => false
          )
      // `a && b` is `b`, or else nothing
      case first: Expression
          if to == call && call.name == Operators.logicalAnd && first.argumentIndex == 1 => false
      // `a ? b : c` is `b` or `c`
      case condition: Expression
          if to == call && call.name == Operators.conditional && condition.argumentIndex == 1 =>
          false
      // a record comes from the database, whoever chose its key
      case key: Expression
          if to == call && key.argumentIndex != 0 &&
              (findsRecord(call.name) || call.methodFullName == RubyCallLinker.RecordLookup) =>
          isResolved(call)
      // `names.fetch(key, default)` reads by the key and does not return it
      case key: Expression if to == call && ReadsByKey.get(call.name).exists(_(key)) =>
          isResolved(call)
      case first: Expression
          if to != first && first.argumentIndex == 1 && (TakesName.contains(call.name) ||
              // `truncate(text)` of a view is given the text
              TakesSize.contains(call.name) && !call.argumentOption(0).forall(isSelf) ||
              // `Shellwords.split(text)` is given the text
              LooksFor.contains(call.name) &&
              !call.argumentOption(0).exists(RubyBlocks.isConstant)) =>
          isResolved(call)
      case receiver: Expression if receiver.argumentIndex == 0 && to == call =>
          RubyBlocks.returnsReceiver(call) || !block
      case _ => true
    end match
  end passes
end RubyDefUse
