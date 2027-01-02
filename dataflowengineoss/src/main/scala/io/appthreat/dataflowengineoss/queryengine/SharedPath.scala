package io.appthreat.dataflowengineoss.queryengine

import scala.collection.AbstractIterator
import scala.collection.immutable.{AbstractSeq, ArraySeq, LinearSeq}

/** A path from a node down to the sink of the query. It is a linked list, so that all paths that go
  * on in the same way toward the sink share that part: a walk only adds elements at the head, and
  * the path of a task goes on with the path of the task it was created from. The length is kept in
  * each cell.
  *
  * Reading an element takes as many steps as there are elements before it. Code that needs indexed
  * access takes a copy with [[firstElements]].
  */
final class SharedPath private (
  first: PathElement,
  rest: SharedPath,
  override val length: Int
) extends AbstractSeq[PathElement]
    with LinearSeq[PathElement]:

  def ::(element: PathElement): SharedPath = new SharedPath(element, this, length + 1)

  override def isEmpty: Boolean = length == 0

  override def head: PathElement =
      if isEmpty then throw new NoSuchElementException("head of empty path") else first

  override def tail: SharedPath =
      if isEmpty then throw new UnsupportedOperationException("tail of empty path") else rest

  override def knownSize: Int = length

  override def lengthCompare(other: Int): Int = Integer.compare(length, other)

  override def iterator: Iterator[PathElement] =
      new AbstractIterator[PathElement]:
        private var path            = SharedPath.this
        override def hasNext        = !path.isEmpty
        override def knownSize: Int = path.length
        override def next(): PathElement =
          val element = path.head
          path = path.tail
          element

  /** A copy of the first `count` elements. */
  def firstElements(count: Int): Vector[PathElement] =
    val elements = new Array[AnyRef](math.max(0, math.min(count, length)))
    var path     = this
    var i        = 0
    while i < elements.length do
      elements(i) = path.head
      path = path.tail
      i += 1
    // a short array becomes the storage of the vector as it is
    Vector.from(ArraySeq.unsafeWrapArray(elements)).asInstanceOf[Vector[PathElement]]

  /** The elements of this path before `end`, followed by `other`. `end` is a part of this path. */
  def replaceFrom(end: SharedPath, other: SharedPath): SharedPath =
    var before = List.empty[PathElement]
    var path   = this
    while path ne end do
      before = path.head :: before
      path = path.tail
    before.foldLeft(other)((joined, element) => element :: joined)

  /** The first part of this path that starts with an element for which `condition` holds, or `end`
    * if there is none before it. `end` is a part of this path.
    */
  inline def findBefore(end: SharedPath)(inline condition: PathElement => Boolean): SharedPath =
    var path = this
    while (path ne end) && !condition(path.head) do path = path.tail
    path
end SharedPath

object SharedPath:
  val Empty: SharedPath = new SharedPath(null, null, 0)

  def from(elements: Iterable[PathElement]): SharedPath =
      elements.toList.reverseIterator.foldLeft(Empty)((path, element) => element :: path)
