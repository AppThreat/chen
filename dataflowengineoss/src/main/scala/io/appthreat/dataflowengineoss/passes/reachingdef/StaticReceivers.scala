package io.appthreat.dataflowengineoss.passes.reachingdef

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.{DispatchTypes, Languages}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** The class names in one Java method that static calls are made on, and the calls that leave the
  * class as it was.
  *
  * The name stands where an object would, as in `KeyPairGenerator.getInstance("RSA")`, and is no
  * variable. A class can keep what it is given all the same: `System.setProperty(k, v)` is read by
  * a later `System.getProperty(k)`. So a call counts as changing the class where
  *
  *   - the class is declared in the project,
  *   - the result of the call is thrown away, or
  *   - the call is handed a value and another call on the class in the method reads it back.
  */
private class StaticReceivers(method: Method):

  private val isJava =
      Cpg(method.graph).metaData.language.contains(Languages.JAVASRC)

  private lazy val callsByClass: Map[String, List[Call]] =
      method.ast.isCall.l
          .flatMap(call => call.argumentOption(0).filter(isClassName(_, call)).map(_.code -> call))
          .groupMap(_._1)(_._2)

  /** Whether `receiver` is the class a static call is made on and the call leaves it as it was. */
  def isUnchangedByCall(receiver: Expression): Boolean =
      isJava && receiver.argumentIndex == 0 && receiver.inCall.headOption.exists { call =>
          isClassName(receiver, call) && !isOwnClass(receiver) &&
          !PackageImports.isDiscarded(call) &&
          !(PackageImports.passesValue(call, Set.empty) &&
              callsByClass.getOrElse(receiver.code, Nil)
                  .exists(other => other != call && readsBack(other, call, receiver)))
      }

  /** A class that does not come with Java can hand back what it kept under any name. */
  private def readsBack(read: Call, write: Call, receiver: Expression): Boolean =
      PackageImports.readsBack(read, write, Set.empty) ||
          read.name != write.name && !read.argument.exists(_.argumentIndex > 0) &&
          !write.methodFullName.startsWith("java.") && !receiver.code.startsWith("java.")

  /** `KeyPairGenerator` or `java.security.KeyPairGenerator`. A name in capitals only can be a
    * constant that the front end did not resolve, unless the call is known to be static.
    */
  private def isClassName(receiver: Expression, call: Call): Boolean =
    val simpleName = receiver.code.substring(receiver.code.lastIndexOf('.') + 1)
    ClassName.matches(receiver.code) &&
    (simpleName.exists(_.isLower) || call.dispatchType == DispatchTypes.STATIC_DISPATCH) &&
    receiver.ast.isIdentifier.forall(_.refsTo.isEmpty)

  private def isOwnClass(receiver: Expression): Boolean =
      StaticReceivers.ownClasses(method.graph)
          .contains(receiver.code.substring(receiver.code.lastIndexOf('.') + 1))

  private val ClassName = """([a-z_]\w*\.)*[A-Z]\w*(\.[A-Z]\w*)*""".r
end StaticReceivers

private object StaticReceivers:

  private val ownClassesByGraph = java.util.Collections.synchronizedMap(
    new java.util.WeakHashMap[overflowdb.Graph, Set[String]]()
  )

  /** The simple names of the classes that the project declares, read once per graph. */
  private def ownClasses(graph: overflowdb.Graph): Set[String] =
      ownClassesByGraph.computeIfAbsent(
        graph,
        g =>
            Cpg(using g).typeDecl.isExternal(false).name
                .map(name => name.substring(name.lastIndexWhere(c => c == '.' || c == '$') + 1))
                .toSet
      )
