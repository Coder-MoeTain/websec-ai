import { CommandCenter } from "./components/CommandCenter";
import { CommandCenterProvider } from "./state/CommandCenterContext";

export default function App() {
  return (
    <CommandCenterProvider>
      <CommandCenter />
    </CommandCenterProvider>
  );
}
