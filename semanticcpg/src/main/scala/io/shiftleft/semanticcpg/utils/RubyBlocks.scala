package io.shiftleft.semanticcpg.utils

import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** What the methods of Ruby's own classes do with the block they are given: what they hand to each
  * of its parameters, and whether the value of the block is part of their result.
  *
  * A method that is not listed hands the block its receiver and returns a value made of its
  * receiver, its arguments and the value of the block.
  */
object RubyBlocks:

  /** On a call outside the project that is given a function in a variable, `xs.each(&f)`. */
  val GivenBlockTag = "ruby-given-block"

  /** The result holds the receiver or parts of it, whatever the block returns. */
  private val KeepsReceiver = Set(
    "each",
    "each_pair",
    "each_entry",
    "each_with_index",
    "each_slice",
    "each_cons",
    "each_char",
    "each_line",
    "each_byte",
    "reverse_each",
    "tap",
    "select",
    "filter",
    "reject",
    "find",
    "detect",
    "find_all",
    "partition",
    "sort_by",
    "min_by",
    "max_by",
    "sort",
    "min",
    "max",
    "take_while",
    "drop_while",
    "delete_if",
    "keep_if",
    "select!",
    "reject!",
    "filter!",
    "sort_by!",
    "uniq",
    "group_by",
    "index_by",
    "chunk_while",
    "slice_when",
    "find_each",
    "find_in_batches",
    "in_batches",
    "with_index",
    "each_with_object",
    "with_object",
    "cycle"
  )

  /** The block only decides or counts, and nothing of its value is in the result. */
  private val KeepsNothing = Set(
    "times",
    "upto",
    "downto",
    "step",
    "each_index",
    "any?",
    "all?",
    "none?",
    "one?",
    "count",
    "index",
    "find_index",
    "rindex",
    "loop"
  )

  /** The result is made of what the block returns and of nothing else. */
  private val MapsReceiver = Set(
    "map",
    "collect",
    "flat_map",
    "collect_concat",
    "filter_map",
    "then",
    "yield_self",
    "map!",
    "sum",
    "collect!",
    "each_with_object",
    "with_object",
    "to_h",
    "instance_eval",
    "instance_exec"
  )

  private val Folds           = Set("inject", "reduce")
  private val WithIndex       = Set("each_with_index", "with_index", "each_with_index_from")
  private val CountedReceiver = """\.(?:each_with_index|with_index(?:\(\d+\))?)\)\.""".r
  private val MadeByBlock     = """(?:::)?(?:Array|Hash|Thread|Fiber)\.new\b""".r
  private val WithObject      = Set("each_with_object", "with_object")
  private val HandsOnNumbers  = Set("times", "upto", "downto", "step", "each_index")

  /** The parameter that a method's block is bound to, named or not. */
  def isBlockParameter(p: MethodParameterIn): Boolean =
      p.code.startsWith("&") || p.name.startsWith("<proc-param-")

  /** Whether the argument is the block of its call: `{ |x| ... }` or `&handler`. It is given to no
    * other parameter than `&block`. A lambda, `->(x) { ... }`, is an argument as any other.
    */
  def isBlockGiven(argument: Expression): Boolean = argument match
    case ref: MethodRef =>
        !ref._refOut.exists {
            case m: Method => m.code.startsWith("->") || m.code.startsWith("lambda")
            case _         => false
        }
    case _ =>
        argument._argumentIn.exists {
            case call: Call => call.code.stripSuffix(")").endsWith(s"&${argument.code}")
            case _          => false
        }

  def isBlockOf(ref: Expression, call: Call): Boolean =
      ref.isInstanceOf[MethodRef] && ref.argumentIndex > 0 && !isMadeProc(call)

  /** `proc { }` and `lambda { }` have the function as their value. */
  def isMadeProc(call: Call): Boolean = call.name == "proc" || call.name == "lambda"

  def isGivenBlock(call: Call): Boolean =
      call._taggedByOut.exists {
          case t: Tag => t.name == GivenBlockTag
          case _      => false
      }

  /** `Hash.new { |hash, key| ... }`: the block makes the values of the new object, and the one
    * value of `Thread.new { ... }`.
    */
  def fillsNewObject(call: Call): Boolean =
      call.name == "initialize" && MadeByBlock.findPrefixOf(call.code).isDefined

  /** Whether the value of the block comes back as part of the result of the call. */
  def returnsBlockValue(call: Call): Boolean =
      !KeepsReceiver.contains(call.name) && !KeepsNothing.contains(call.name)

  /** `break v` in a block ends the call that was given the block, with `v` as its result. */
  def endsCall(returned: Return): Boolean = returned.code.startsWith("break")

  def endsCall(block: MethodRef): Boolean =
      block._refOut.collect { case m: Method => m }.exists(_.methodReturn.toReturn.exists(endsCall))

  /** Whether the receiver is part of the result of a call that is given a block. */
  def returnsReceiver(call: Call): Boolean =
      !MapsReceiver.contains(call.name) && !KeepsNothing.contains(call.name) &&
          !Folds.contains(call.name)

  /** The object that `each_with_object(memo)` hands to its block and returns. */
  def memoOf(call: Call): Option[Expression] =
      if WithObject.contains(call.name) then call.argumentOption(1).filterNot(isFunction) else None

  def isMemoParameter(call: Call, param: MethodParameterIn): Boolean =
      WithObject.contains(call.name) && param.index == 2

  /** What the block gets back of what it returned the last time. */
  def isFoldedParameter(call: Call, param: MethodParameterIn): Boolean =
      Folds.contains(call.name) && param.index == 1

  private def isFunction(e: Expression): Boolean = e.isInstanceOf[MethodRef]

  private def isSelf(e: Expression): Boolean = e match
    case i: Identifier => i.name == "self"
    case _             => false

  /** Whether it is the name of a class, a module or another constant. */
  def isConstant(e: Expression): Boolean = e match
    case _: TypeRef => true
    case c: Call =>
        c.name == Operators.fieldAccess && c.argumentOption(2).exists {
            case f: FieldIdentifier => f.canonicalName.headOption.exists(_.isUpper)
            case _                  => false
        } || c.name == Operators.assignment && c.argumentOption(2).exists(isConstant)
    // `CSV.parse(text)` is written `(<tmp-0> = CSV).parse(text)`
    case i: Identifier if i.name.startsWith("<tmp-") && i.argumentIndex == 0 =>
        i._argumentIn.collectFirst { case c: Call => c }.flatMap(
          _.astChildren.headOption
        ).collect { case named: Call if named.name == Operators.fieldAccess => named }.flatMap(
          _.argumentOption(1)
        ).collect { case made: Call if made.name == Operators.assignment => made }.exists(made =>
            made.argumentOption(1).exists(_.code == i.name) && isConstant(made)
        )
    case _ => false

  /** `COLORS.each { |color| }` and `ARGF.each_line { |line| }` */
  private def goesThrough(call: Call): Boolean =
      KeepsReceiver.contains(call.name) || MapsReceiver.contains(call.name)

  /** The expressions of a call that the parameter of its block gets its value from. */
  def handedTo(call: Call, param: MethodParameterIn): List[Expression] =
    val receiver  = call.argument.filter(_.argumentIndex == 0).l
    val arguments = call.argument.filter(a => a.argumentIndex != 0 && !isFunction(a)).l
    if param.index == 0 || HandsOnNumbers.contains(call.name) then Nil
    // `xs.each_with_index.map { |x, i| ... }`
    else if param.index == 2 && CountedReceiver.findFirstIn(call.code).isDefined then Nil
    else if WithIndex.contains(call.name) then if param.index == 1 then receiver else Nil
    else if WithObject.contains(call.name) then
      if param.index == 1 then receiver else memoOf(call).toList
    else if Folds.contains(call.name) then
      if param.index == 1 && arguments.nonEmpty then arguments else receiver
    // `File.open(path) { |file| }` and `open(path) { |file| }` have nothing else to hand on
    else if receiver.forall(isSelf) then arguments
    else if arguments.nonEmpty && receiver.forall(isConstant) && !goesThrough(call) then arguments
    else if call.name == "fetch" || call.name == "with_options" then arguments
    else receiver
end RubyBlocks
