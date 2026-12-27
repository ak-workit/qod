package ai.starlake.quack.ondemand.exports

/** [[InMemoryExportStore]] held to [[ExportStoreContract]], so specs that use it see the Postgres
  * store's behaviour.
  */
class InMemoryExportStoreSpec extends ExportStoreContract:
  def withStore(test: ExportStore => Unit): Unit = test(new InMemoryExportStore)
