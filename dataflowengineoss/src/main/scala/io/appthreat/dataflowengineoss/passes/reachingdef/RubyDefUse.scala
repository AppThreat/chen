package io.appthreat.dataflowengineoss.passes.reachingdef

import io.appthreat.x2cpg.frontendspecific.ruby2atom.{RubyCallLinker, RubyCoreMethods}
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.RubyBlocks

/** What the methods of Ruby's own classes do with their receiver and arguments, as far as the calls
  * of a method are concerned that the project does not define. Ruby's strings, arrays and hashes
  * have many methods that return a new object and only some that change the one they are called on.
  */
private[dataflowengineoss] object RubyDefUse:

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

  /** Calls whose first argument is the name of a method, or a size. */
  private val TakesNameOrSize = Set(
    "send",
    "public_send",
    "__send__",
    "try",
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
  private def nameOf(call: Call): String =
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

  def isResolved(call: Call): Boolean =
      call._callOut.exists {
          case m: Method => !m.isExternal
          case _         => false
      }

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
        // the response of a Rack application
        name == "call" && call.argument.exists(a => a.argumentIndex == 1 && a.code == "env") &&
        !isResolved(call) ||
        (HoldsNothing.contains(name) || name.length > 1 && name.endsWith("?")) && !isResolved(call)
    case _ => false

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

  /** Whether `argument` is the same after the call it is an argument of. */
  def isUnchangedByCall(argument: Expression): Boolean =
      argument._argumentIn.collectFirst { case c: Call => c }.exists { call =>
          // the instance variables and attributes set before the call keep what they hold
          if argument.argumentIndex == 0 && isSelf(argument) && !isOperator(call.name) then true
          else if argument.argumentIndex == 0 && !isOperator(call.name) &&
            OnClass.findPrefixOf(call.code).isDefined
          then !AddsToClass.contains(call.name)
          else if isOperator(call.name) || isResolved(call) then false
          else if argument.argumentIndex == 0 && LeavesReceiver.contains(call.name) then true
          else if argument.argumentIndex == 0 then
            !call.name.endsWith("!") && !ChangesReceiver.contains(call.name) &&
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
            case result: Call if result == call => RubyBlocks.returnsBlockValue(call)
            case receiver: Expression           =>
                // `text.sub!(/x/) { v }` puts the value of the block into the text
                receiver.argumentIndex == 0 && (RubyBlocks.fillsNewObject(call) ||
                    call.name.endsWith("!") && RubyBlocks.returnsBlockValue(call))
            case _ => false
          )
      // a record comes from the database, whoever chose its key
      case key: Expression
          if to == call && key.argumentIndex != 0 &&
              (findsRecord(call.name) || call.methodFullName == RubyCallLinker.RecordLookup) =>
          isResolved(call)
      // `names.fetch(key, default)` reads by the key and does not return it
      case key: Expression if to == call && ReadsByKey.get(call.name).exists(_(key)) =>
          isResolved(call)
      case first: Expression
          if to == call && first.argumentIndex == 1 && TakesNameOrSize.contains(call.name) =>
          isResolved(call)
      case receiver: Expression if receiver.argumentIndex == 0 && to == call =>
          RubyBlocks.returnsReceiver(call) || !block
      case _ => true
    end match
  end passes
end RubyDefUse
