package ai.starlake.quack.edge.adapter

/** A result reader whose close COMMITs the write it read ([[StampedCommitArrowReader]]). A caller
  * that gave up on the result (a timeout reported to the client as a failure) disarms it first, so
  * the close only releases: the connection goes without a COMMIT and the write rolls back.
  */
trait CommitOnClose:
  /** No COMMIT from now on, whether at the end of the stream or at close. */
  def disarm(): Unit

  /** [[disarm]], saying whether it was in time: false when a COMMIT was already taken, under way or
    * done, so the write may land whatever is done now. Never waits for that COMMIT.
    */
  def tryDisarm(): Boolean =
    disarm()
    !committedAtEnd

  /** True once the end of the stream ran the COMMIT and it succeeded: the write landed, whatever
    * stops the statement afterwards.
    */
  def committedAtEnd: Boolean = false

/** A result reader that can have its node interrupt the statement while the reader stays open
  * ([[ChainedQuackArrowReader]]), so a read in flight ends with the node's answer on the reading
  * thread rather than with buffers closed under it (GHSA-5px6-7m8w-p99q). Bounded, and never
  * throws.
  */
trait InterruptsNode:
  def interruptNode(): Unit
