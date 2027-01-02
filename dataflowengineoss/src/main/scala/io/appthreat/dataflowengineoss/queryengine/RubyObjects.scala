package io.appthreat.dataflowengineoss.queryengine

import io.shiftleft.codepropertygraph.generated.Operators
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.utils.ArgumentBinding.isRuby
import io.shiftleft.semanticcpg.utils.Limits

import scala.annotation.tailrec
import scala.collection.mutable

/** Which Ruby object a value is kept in.
  *
  * After `a = Job.new(text)` and `b = Job.new("ls")`, `b.run` reads the `@text` of `b`. A walk that
  * came from there to the parameter of the constructor cannot go on to what `a` was made with. This
  * tells objects apart that are used where they are made, or through a local variable that is
  * assigned once. All others may be the same.
  */
private[queryengine] object RubyObjects:

  /** Whether the parameter at the head of `path` can be given `argument`. */
  def canPass(argument: Expression, path: SharedPath): Boolean =
      !isRuby(argument) || (path.head.node match
        case param: MethodParameterIn =>
            readOfField(param.method, path.tail).forall { rest =>
                argument.inCall.nextOption().forall { call =>
                    objectOf(call).forall(mayRead(_, param.method, rest))
                }
            }
        case _ => true
      )

  /** An object by the block of its `new`, and the variable that has it. Without one, the object may
    * be given to anything.
    */
  private case class Made(block: Block, variable: Option[String], method: Method)

  /** The path from where another method reads the instance variable that `setter` has set. */
  private def readOfField(setter: Method, path: SharedPath): Option[SharedPath] =
      outside(setter, path).filter(_.head.node match
        case read: Call => read.name == Operators.fieldAccess && read.code.startsWith("self.@") &&
            !read.code.startsWith("self.@@")
        case _ => false
      )

  /** `path` from the first node on that is not in `method` or a block of it. */
  @tailrec
  private def outside(method: Method, path: SharedPath): Option[SharedPath] =
      if path.isEmpty then None
      else
        path.head.node match
          case node: CfgNode if nameOf(node.method) != nameOf(method) => Some(path)
          case _                                                      => outside(method, path.tail)

  /** The full name of the method around a block, or of the method itself. */
  private def nameOf(method: Method): String =
    val block = method.fullName.indexOf(".<lambda>")
    if block < 0 then method.fullName else method.fullName.take(block)

  /** Whether the read at the head of `path` can be one of the object `made`. */
  private def mayRead(made: Made, setter: Method, path: SharedPath): Boolean =
    val reader = path.head.node.asInstanceOf[Call].method
    calledOn(reader, path) match
      case Some(other) => other.block == made.block
      case None =>
          isHandedOn(reader) || made.variable.forall(canRun(made, _, setter, nameOf(reader)))

  /** The object that the path leaves `reader` to, as `b` where it goes on at `b.text`. */
  @tailrec
  private def calledOn(reader: Method, path: SharedPath): Option[Made] =
      outside(reader, path) match
        case Some(rest) =>
            rest.head.node match
              case call: Call if call._callOut.exists {
                      case m: Method => nameOf(m) == nameOf(reader)
                      case _         => false
                  } =>
                  if isOnSelf(call) then calledOn(call.method, rest) else objectOf(call)
              case _ => None
        case None => None

  /** `job.method(:run)`, which anything can call */
  private def isHandedOn(method: Method): Boolean =
      !method.fullName.contains(".<lambda>") && method._refIn.exists(_.isInstanceOf[MethodRef])

  private def isOnSelf(call: Call): Boolean = call.argumentOption(0).exists {
      case i: Identifier => i.name == "self"
      case _             => false
  }

  /** The object that a constructor makes, or that a method is called on. */
  private def objectOf(call: Call): Option[Made] =
      if call.name == Constructor then
        call.astIn.collectAll[Block].nextOption().filter(makesObject).map { block =>
            block.astIn.collectAll[Call].nextOption().filter(_.name == Operators.assignment)
                .flatMap(_.argumentOption(1)).collect { case i: Identifier => i }
                .flatMap(heldBy).filter(_.block == block)
                .getOrElse(Made(block, None, call.method))
        }
      else
        call.argumentOption(0).flatMap {
            case i: Identifier if i.name != "self" => heldBy(i)
            // `Job.new(text).run`
            case made: Call if made.name == Operators.assignment && made.code.startsWith("<tmp-") =>
                made.argumentOption(2).collect {
                    case block: Block if makesObject(block) => Made(block, None, call.method)
                }
            case _ => None
        }

  /** What a local variable has, when it is assigned once and to a `new`. */
  private def heldBy(variable: Identifier): Option[Made] =
    val method = variable.method
    if method.fullName.contains(".<lambda>") || variable.name.startsWith("<tmp-") ||
      method.parameter.exists(_.name == variable.name)
    then None
    else
      nodesOf(method).collect {
          case call: Call
              if call.name.startsWith(Operators.assignment) &&
                  call.argumentOption(1).exists(_.code == variable.name) => call
      }.toList match
        case single :: Nil if single.method == method =>
            single.argumentOption(2).collect {
                case block: Block if makesObject(block) =>
                    Made(block, Option.when(isStatement(single))(variable.name), method)
            }
        case _ => None

  /** Whether nothing takes the value of `a = Job.new(text)` itself. */
  @tailrec
  private def isStatement(node: AstNode): Boolean =
      node._astIn.nextOption() match
        case Some(_: Method)                => true
        case Some(around: Block)            => isStatement(around)
        case Some(around: ControlStructure) => isStatement(around)
        case _                              => false

  private def makesObject(block: Block): Boolean =
      block.astChildren.isCall.exists(c =>
          c.name == Constructor && c._callOut.exists {
              case m: Method => !m.isExternal
              case _         => false
          }
      )

  /** The nodes of a method and of the blocks in it. */
  private def nodesOf(method: Method): Iterator[AstNode] =
    val seen  = mutable.HashSet(method.id())
    val queue = mutable.Queue(method)
    val nodes = mutable.LinkedHashMap.empty[Long, AstNode]
    while queue.nonEmpty do
      queue.dequeue().ast.foreach { node =>
        nodes.getOrElseUpdate(node.id(), node)
        node match
          case ref: MethodRef =>
              ref._refOut.collectAll[Method].filter(m => seen.add(m.id())).foreach(queue += _)
          case _ =>
      }
    nodes.valuesIterator

  /** Whether the method called `reader` can run on the object, by what its method calls on it and
    * what those methods call on themselves. It can when the object is given to anything else.
    */
  private def canRun(made: Made, variable: String, setter: Method, reader: String): Boolean =
    val seen  = mutable.HashSet(nameOf(setter))
    val queue = mutable.Queue(setter)
    def isKnown(method: Method, variable: String): Boolean =
        nodesOf(method).forall {
            case i: Identifier if i.name == variable =>
                usedBy(i).exists { callees =>
                  callees.foreach(m => if seen.add(nameOf(m)) then queue += m)
                  true
                }
            case _ => true
        }
    def isNamedInText = nodesOf(made.method).exists {
        case c: Call =>
            c.name == "each_object" ||
            FindsByName.contains(c.name) && c.argument.forall(!_.isInstanceOf[MethodRef])
        case _ => false
    }
    var known = !isNamedInText && made.block.astChildren.isCall.nameExact(Constructor).forall { c =>
      c._callOut.collectAll[Method].foreach(m => if seen.add(nameOf(m)) then queue += m)
      true
    } && isKnown(made.method, variable)
    while known && queue.nonEmpty && !seen.contains(reader) do
      known = seen.sizeIs <= Limits.RubyMethodsOfObject && isKnown(queue.dequeue(), "self")
    !known || seen.contains(reader)
  end canRun

  /** The methods that a use of an object runs on it, or nothing where that is not known. */
  private def usedBy(variable: Identifier): Option[List[Method]] =
      variable._argumentIn.collectAll[Call].toList match
        case call :: Nil =>
            if call.name == Operators.fieldAccess then
              Option.when(
                call._receiverIn.hasNext || call.code.startsWith("self.@") ||
                    call.code.startsWith("self.") && call.code.charAt(5).isUpper
              )(Nil)
            else if call.name == Operators.assignment && variable.argumentIndex == 1 then Some(Nil)
            else if variable.argumentIndex != 0 then None
            else
              val callees = call._callOut.collectAll[Method].filterNot(_.isExternal).toList
              if callees.nonEmpty then Some(callees)
              else
                Option.when(call.name == "defined?" ||
                    call.methodFullName.startsWith("__core.Kernel.") &&
                    !RunsOthers.contains(call.name))(Nil)
        case _ => None

  private val Constructor = "initialize"

  /** Calls that reach an object by the name of its variable. */
  private val FindsByName = Set("binding", "eval", "instance_eval")

  /** Methods of every object that run another one on it, or hand it on. */
  private val RunsOthers = Set(
    "send",
    "public_send",
    "__send__",
    "method",
    "instance_eval",
    "instance_exec",
    "eval",
    "binding",
    "tap",
    "then",
    "yield_self",
    "dup",
    "clone",
    "itself"
  )
end RubyObjects
