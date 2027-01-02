package io.appthreat.dataflowengineoss.queryengine

import io.appthreat.dataflowengineoss.semantics.PhpFrameworkSemantics
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding.isPhp
import io.shiftleft.semanticcpg.utils.PhpCallbacks

/** The PHP expressions whose value holds nothing of what they are given.
  *
  *   - A number, a truth value or a digest: `(int) $x`, `strlen($x)`, `$x * 2`, `$a === $b`. Nobody
  *     can put a command or a tag into one.
  *   - A variable after `unset($x)`.
  *   - A value that is bound to a prepared statement, which the database never reads as SQL.
  *   - An argument quoted by `escapeshellarg`, for a shell.
  *
  * A query that begins at such a call, `md5($password)`, asks what the call is given and is
  * answered as for any other call.
  */
private[queryengine] object PhpPlainValues:

  private val PlainFunctions = Set(
    "absint",
    "abs",
    "array_key_exists",
    "array_product",
    "array_sum",
    "bindec",
    "boolval",
    "ceil",
    "checkdate",
    "count",
    "crc32",
    "ctype_alnum",
    "ctype_alpha",
    "ctype_digit",
    "ctype_lower",
    "ctype_space",
    "ctype_upper",
    "ctype_xdigit",
    "decbin",
    "dechex",
    "decoct",
    "doubleval",
    "file_exists",
    "filemtime",
    "filesize",
    "floatval",
    "floor",
    "fmod",
    "hash",
    "hash_equals",
    "hash_file",
    "hash_hmac",
    "hexdec",
    "iconv_strlen",
    "in_array",
    "intdiv",
    "intval",
    "ip2long",
    "is_array",
    "is_bool",
    "is_callable",
    "is_dir",
    "is_file",
    "is_float",
    "is_int",
    "is_link",
    "is_null",
    "is_numeric",
    "is_object",
    "is_readable",
    "is_string",
    "is_writable",
    "key_exists",
    "levenshtein",
    "mb_stripos",
    "mb_strlen",
    "mb_strpos",
    "mb_strripos",
    "mb_strrpos",
    "md5",
    "md5_file",
    "octdec",
    "ord",
    "password_hash",
    "password_verify",
    "preg_match",
    "preg_match_all",
    "round",
    "sha1",
    "sha1_file",
    "similar_text",
    "sizeof",
    "str_contains",
    "str_ends_with",
    "str_starts_with",
    "strcasecmp",
    "strcmp",
    "stripos",
    "strlen",
    "strnatcasecmp",
    "strnatcmp",
    "strncasecmp",
    "strncmp",
    "strpos",
    "strripos",
    "strrpos",
    "strtotime",
    "substr_compare",
    "substr_count",
    "version_compare"
  )

  /** The plain functions that write one of their arguments, as `preg_match` does its matches. */
  private val Writers = Set("preg_match", "preg_match_all", "similar_text")

  private val PlainTypes =
      Set("int", "integer", "float", "double", "real", "bool", "boolean", "unset")

  private val PlainOperators = Set(
    Operators.subtraction,
    Operators.multiplication,
    Operators.division,
    Operators.modulo,
    Operators.exponentiation,
    Operators.equals,
    Operators.notEquals,
    Operators.lessThan,
    Operators.lessEqualsThan,
    Operators.greaterThan,
    Operators.greaterEqualsThan,
    Operators.compare,
    Operators.logicalAnd,
    Operators.logicalOr,
    Operators.logicalNot,
    Operators.instanceOf,
    "<operator>.identical",
    "<operator>.notIdentical",
    "<operator>.logicalXor"
  )

  private val Additions = Set(Operators.addition, Operators.plus)

  /** A pattern for every character that is not a digit, a point or a sign. */
  private val AllButDigits = """([/#~@!%])(\\D|\[\^(0-9|\\d)(\\?[.-])*\])[+]?\1[imsu]*""".r

  private val EnumLookups = Set("from", "tryFrom")

  private val enums = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Set[String]]()
  )

  private val Unset          = "unset"
  private val ShellArgument  = "escapeshellarg"
  private val ShellFunctions = Set("exec", "passthru", "popen", "proc_open", "shell_exec", "system")

  /** The argument with the query, for the functions and methods that take values to bind after it.
    */
  private val QueryFunctions =
      Map("mysqli_execute_query" -> 2, "pg_query_params" -> 2, "sqlsrv_query" -> 2)
  private val QueryMethods = Set("executeQuery", "executeStatement")
  private val FacadeMethods =
      Set("affectingStatement", "delete", "insert", "select", "selectOne", "statement", "update")

  /** Whether the value of `node` holds nothing of its arguments. */
  def isPlain(node: StoredNode): Boolean =
      node match
        case call: Call =>
            (PlainFunctions.contains(call.name) && call.methodFullName == call.name ||
                PlainOperators.contains(call.name) ||
                call.name == Operators.cast && call.argumentOption(1).exists(t =>
                    PlainTypes.contains(t.code.toLowerCase)
                ) ||
                Additions.contains(call.name) && call.argument.exists(isNumber) ||
                keepsOnlyDigits(call) || isNumberFilter(call) || isCaseOfEnum(call) ||
                runsPlainFunction(call)) && isPhp(call)
        case _ => false

  /** `preg_replace("/[^0-9]/", "", $x)`, which leaves no more of the value than a number has. */
  private def keepsOnlyDigits(call: Call): Boolean =
      call.name == "preg_replace" && call.methodFullName == call.name &&
          call.argument.size == 3 &&
          call.argumentOption(1).flatMap(PhpCallbacks.literal).exists(AllButDigits.matches) &&
          call.argumentOption(2).flatMap(PhpCallbacks.literal).exists(_.forall(isDigit))

  private def isDigit(c: Char): Boolean = c >= '0' && c <= '9'

  /** `filter_var($x, FILTER_VALIDATE_INT)`, where no default is given that may be something else.
    */
  private def isNumberFilter(call: Call): Boolean =
      call.name == "filter_var" && call.methodFullName == call.name &&
          call.argument.size == 2 && call.argumentOption(2).exists(filter =>
              PhpFrameworkSemantics.Php.numberFilters.contains(filter.code.stripPrefix("\\"))
          )

  /** `Status::from($x)` is one of the cases that the enum declares. */
  private def isCaseOfEnum(call: Call): Boolean =
      EnumLookups.contains(call.name) &&
          enumsOf(call.graph).exists(name =>
              call.methodFullName.startsWith(name) &&
                  call.methodFullName.length == name.length + 2 + call.name.length
          )

  private def enumsOf(graph: overflowdb.Graph): Set[String] =
      enums.computeIfAbsent(
        graph,
        g =>
            Cpg(using g).typeDecl.isExternal(false)
                .filter(_.member.code.exists(_.startsWith("case "))).fullName.toSet
      )

  /** `array_map("intval", $a)` */
  private def runsPlainFunction(call: Call): Boolean =
      PhpCallbacks.of(call).filter(_.result == PhpCallbacks.Result.OfCallback)
          .flatMap(PhpCallbacks.functionArgument(call, _)).flatMap(PhpCallbacks.literal)
          .exists(name => PlainFunctions.contains(name.stripPrefix("\\").toLowerCase))

  /** `$a + $b` may also join two arrays, but not where one of them is a number. */
  private def isNumber(e: Expression): Boolean =
      e match
        case l: Literal => l.code.headOption.exists(c => c.isDigit || c == '.')
        case c: Call    => !Additions.contains(c.name) && isPlain(c)
        case _          => false

  /** Whether `value` is quoted for the shell that the query's sink runs. */
  def isQuotedFor(sink: StoredNode, value: StoredNode): Boolean =
      (value, sink) match
        case (quoted: Call, run: Call) =>
            quoted.name == ShellArgument && ShellFunctions.contains(run.name) && isPhp(quoted)
        case _ => false

  /** The argument of `call` that is its query, where the others are only bound to it. */
  def queryOf(call: Call): Option[Int] =
      if !mayBindValues(call.name) || !isPhp(call) then None
      else
        QueryFunctions.get(call.name).orElse {
            val before = call.code.takeWhile(_ != '(')
            Option.when(
              QueryMethods.contains(call.name) && before.contains("->") ||
                  call.name == "prepare" && before.endsWith("wpdb->prepare") ||
                  FacadeMethods.contains(call.name) &&
                  (before == "DB::" + call.name || before.endsWith("\\DB::" + call.name))
            )(1)
        }

  private def mayBindValues(name: String): Boolean =
      name == "prepare" || QueryFunctions.contains(name) || QueryMethods.contains(name) ||
          FacadeMethods.contains(name)

  /** Leaves out of `parents` what `node` does not hold.
    *
    * @param isSink
    *   whether the query begins at `node`
    */
  def without(
    node: StoredNode,
    parents: Vector[PathElement],
    isSink: Boolean
  ): Vector[PathElement] =
    val held = node match
      case call: Call if !isSink && isPlain(call) => parents.filterNot(isArgumentOf(_, call))
      case call: Call =>
          queryOf(call).fold(parents)(query =>
              parents.filterNot(p =>
                  isArgumentOf(p, call) && p.node.asInstanceOf[Expression].argumentIndex != query
              )
          )
      // what a function does not write holds nothing of its other arguments
      case argument: Expression =>
          argument.inCall.nextOption().fold(parents) { call =>
              if queryOf(call).isDefined || isPlain(call) && !Writers.contains(call.name) ||
                namesFunctionOf(argument, call)
              then
                parents.filterNot(isArgumentOf(_, call))
              else parents
          }
      case _ => parents
    held.filterNot(p => isUnset(p.node, node))
  end without

  /** Whether the variable says what function `call` runs, as in `$f($x)`. Running it leaves the
    * variable as it is.
    */
  private def namesFunctionOf(variable: Expression, call: Call): Boolean =
      variable.isInstanceOf[Identifier] && isPhp(call) && (
        variable.argumentIndex == 0 && call.name.startsWith("$") && !call.code.contains("->") ||
            PhpCallbacks.of(call).flatMap(PhpCallbacks.functionArgument(call, _)).contains(variable)
      )

  private def isArgumentOf(parent: PathElement, call: Call): Boolean =
      parent.node match
        case e: Expression => e.inCall.contains(call)
        case _             => false

  /** Whether `variable` was given to `unset` and is then read as `node`. */
  private def isUnset(variable: StoredNode, node: StoredNode): Boolean =
      variable match
        case i: Identifier => isGivenToUnset(i)
        case c: Call
            if c.name == Operators.indexAccess || c.name == Operators.fieldAccess =>
            node match
              case read: Call => read.code == c.code && isGivenToUnset(c)
              case _          => false
        case _ => false

  private def isGivenToUnset(e: Expression): Boolean =
      e.inCall.exists(_.name == Unset) && isPhp(e)
end PhpPlainValues
