# Quick start: your first 10 minutes

The demo uses synthetic traffic and changes nothing on your network.

1. **Start it.** Follow the three demo commands in the [README](../README.md#try-the-demo). The password
   needs 12 or more characters, and is not shown as you type. The first build takes several minutes.
2. **Check it is ready.** `curl http://localhost:8000/readyz` should show `"ready":true`. It may take
   up to a minute.
3. **Sign in** at http://localhost:8000. The bar at the top should say *Not enforcing (simulation)* and
   *Non-production*. Nothing in the demo is really blocked.
4. **See an attack.** Open **System health**, find *Demo traffic*, and choose *Simulate attack*. Within a few
   seconds it appears under **Threat detection**.
5. **Investigate.** Select the alert to see why it was raised, what happened and the recommended
   response. Set its status to *Investigating* and add a note.
6. **Try a rule.** In **Firewall**, block `198.51.100.10` (an address reserved for documentation). It is
   saved as *simulated*. Delete it, then undo the deletion under *Operator changes*.
7. **Check the record.** In **Audit and compliance**, choose *Verify now*. The demo has no audit key, so it warns that
   a complete rewrite would go unnoticed. Real deployments made with setup always have a key.

The demo lets the AI act on its own only because its traffic is like the AI's training data. **On a real
network, leave that off.** Next: [Installation](INSTALLATION.md).
