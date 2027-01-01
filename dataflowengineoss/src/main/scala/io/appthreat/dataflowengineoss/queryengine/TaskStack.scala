package io.appthreat.dataflowengineoss.queryengine

/** The tasks that were solved to arrive at a task, from the sink of the query to that task. A stack
  * is never empty.
  *
  * Every task has a stack, and it is the stack of the task it was created from with one more
  * fingerprint. The stack is linked from the newest task to the oldest, so that all tasks created
  * from one task share its stack and appending is a single small object.
  *
  * @param last
  *   the newest task
  * @param before
  *   the stack without the newest task, null when there is no other task
  */
final class TaskStack private (
  val last: TaskFingerprint,
  private val before: TaskStack,
  val size: Int
):

  def :+(fingerprint: TaskFingerprint): TaskStack = new TaskStack(fingerprint, this, size + 1)

  /** The same stack with another newest task. */
  def withLast(fingerprint: TaskFingerprint): TaskStack = new TaskStack(fingerprint, before, size)

  /** The oldest task, a sink of the query. */
  def head: TaskFingerprint =
    var stack = this
    while stack.before != null do stack = stack.before
    stack.last

  /** Whether the newest task is on the stack a second time. The stack a task is appended to has
    * passed this check itself, so this tells whether the stack has any repetition.
    */
  def isLastRepeated: Boolean =
    var stack = before
    // the hash is kept in the fingerprint and tells most of them apart
    while stack != null &&
      !(stack.last.hashCode == last.hashCode && stack.last == last)
    do stack = stack.before
    stack != null

  /** The tasks from the oldest to the newest. */
  def toList: List[TaskFingerprint] =
    var result           = List.empty[TaskFingerprint]
    var stack: TaskStack = this
    while stack != null do
      result = stack.last :: result
      stack = stack.before
    result

  /** The tasks from the oldest to the one before the newest. */
  def parents: List[TaskFingerprint] = if before == null then Nil else before.toList

  override def equals(other: Any): Boolean =
      other match
        case that: TaskStack if size == that.size =>
            var here: TaskStack  = this
            var there: TaskStack = that
            // both have the same length, so they reach their ends or a shared part together
            while (here ne there) && here.last == there.last do
              here = here.before
              there = there.before
            here eq there
        case _ => false

  override def hashCode: Int =
    var hash             = size
    var stack: TaskStack = this
    while stack != null do
      hash = 31 * hash + stack.last.hashCode
      stack = stack.before
    hash

  override def toString: String = toList.mkString("TaskStack(", ", ", ")")
end TaskStack

object TaskStack:
  def apply(first: TaskFingerprint, others: TaskFingerprint*): TaskStack =
      others.foldLeft(new TaskStack(first, null, 1))(_ :+ _)
