import { useState } from 'react';

export default function App() {
  const [count, setCount] = useState(0);

  return (
    <div style={{ padding: '2rem', fontFamily: 'sans-serif' }}>
      <h1>React + Vite Demonstration</h1>
      <p>Demonstration component for technology detection.</p>
      <button onClick={() => setCount((c) => c + 1)}>
        Count is: {count}
      </button>
    </div>
  );
}
